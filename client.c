/* client.c - MiniMail client: a text-mode "Outlook-like" mail program
 *
 * usage: mailclient -s server -p port [-u user#domain] [-w password] [-T]
 *   -T  upgrade the connection with STARTTLS before logging in
 *
 * Shell commands: folders | list [folder] | read <folder> <n> | save <folder> <n> <file|#> [dir]
 *                 compose | del <folder> <n> | search <text> | help | quit
 */
#include "common.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <termios.h>
#include <sys/stat.h>
#include <ctype.h>

typedef struct {
    char id[64];
    long size;
    int natt;
    char peer[192], date[96], subject[512];
} mi_t;

static conn_t C;
static SSL_CTX *cctx;
static char resp[2048];
static char self[192];
static mi_t *items[3];
static int nitems[3];
static const char *FOLDERS[3] = { "Inbox", "Sent", "Trash" };
static char last_att[16][128];
static int n_last_att;

static int fidx(const char *f)
{
    for (int i = 0; i < 3; i++) if (!strcasecmp(f, FOLDERS[i])) return i;
    return -1;
}

/* send one command line, read one status line; returns numeric code */
static int sendcmd(const char *fmt, ...)
{
    char tmp[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(tmp, sizeof tmp, fmt, ap);
    va_end(ap);
    if (conn_printf(&C, "%s\r\n", tmp) < 0) return -1;
    if (conn_readline(&C, resp, sizeof resp) < 0) { snprintf(resp, sizeof resp, "connection lost"); return -1; }
    return atoi(resp);
}

static char *prompt(const char *label, char *buf, size_t n)
{
    printf("%s", label);
    fflush(stdout);
    if (!fgets(buf, (int)n, stdin)) return NULL;
    buf[strcspn(buf, "\r\n")] = 0;
    return buf;
}

/* ---------------- listing ---------------- */
static int fetch_list(int fi)
{
    int code = sendcmd("LIST %s", FOLDERS[fi]);
    if (code != 211) { printf("  error: %s\n", resp); return -1; }
    int n = atoi(resp + 4);
    free(items[fi]);
    items[fi] = calloc((size_t)(n > 0 ? n : 1), sizeof(mi_t));
    nitems[fi] = 0;
    char line[4096];
    while (conn_readline(&C, line, sizeof line) >= 0) {
        if (!strcmp(line, ".")) break;
        char *f[5];
        char *p = line;
        int k;
        for (k = 0; k < 5; k++) {
            f[k] = p;
            char *q = strchr(p, '|');
            if (!q) break;
            *q = 0;
            p = q + 1;
        }
        if (k < 5 || nitems[fi] >= n) continue;
        mi_t *m = &items[fi][nitems[fi]++];
        snprintf(m->id, sizeof m->id, "%s", f[0]);
        m->size = atol(f[1]);
        m->natt = atoi(f[2]);
        snprintf(m->peer, sizeof m->peer, "%s", f[3]);
        snprintf(m->date, sizeof m->date, "%s", f[4]);
        snprintf(m->subject, sizeof m->subject, "%s", p);
    }
    return 0;
}

static void show_folders(void)
{
    int code = sendcmd("STAT");
    int a = 0, b = 0, c = 0;
    if (code == 211) sscanf(resp + 4, "inbox=%d sent=%d trash=%d", &a, &b, &c);
    printf("\n  +-- Folders -------------------------+\n");
    printf("  |  Inbox (%d)   Sent (%d)   Trash (%d)  |\n", a, b, c);
    printf("  +------------------------------------+\n");
}

static void show_list(int fi)
{
    if (fetch_list(fi) < 0) return;
    printf("\n  == %s (%d messages) ==\n", FOLDERS[fi], nitems[fi]);
    printf("  %3s  %-20s  %-22s  %-28s  %3s  %7s\n", "#", "Date", fi == 1 ? "To" : "From", "Subject", "Att", "Size");
    for (int i = 0; i < nitems[fi]; i++) {
        mi_t *m = &items[fi][i];
        const char *d = strlen(m->date) > 5 ? m->date + 5 : m->date;
        printf("  %3d  %-20.20s  %-22.22s  %-28.28s  %3s  %7ld\n", i + 1, d, m->peer, m->subject,
               m->natt ? "[+]" : "", m->size);
    }
    if (!nitems[fi]) printf("  (empty)\n");
}

static mi_t *pick(const char *fo, const char *num, int *fi_out)
{
    int fi = fidx(fo);
    if (fi < 0) { printf("  unknown folder '%s' (Inbox|Sent|Trash)\n", fo); return NULL; }
    if (fetch_list(fi) < 0) return NULL;
    int n = atoi(num);
    if (n < 1 || n > nitems[fi]) { printf("  no message #%s in %s\n", num, FOLDERS[fi]); return NULL; }
    *fi_out = fi;
    return &items[fi][n - 1];
}

/* ---------------- read ---------------- */
static void cmd_read(const char *fo, const char *num)
{
    int fi;
    mi_t *m = pick(fo, num, &fi);
    if (!m) return;
    if (sendcmd("RETR %s %s", FOLDERS[fi], m->id) != 250) { printf("  error: %s\n", resp); return; }
    char line[4096];
    int in_hdr = 1;
    n_last_att = 0;
    printf("\n  ------------------------------------------------------------\n");
    while (conn_readline(&C, line, sizeof line) >= 0) {
        if (!strcmp(line, ".")) break;
        char *l = line[0] == '.' ? line + 1 : line;
        if (in_hdr) {
            if (!*l) {
                in_hdr = 0;
                printf("  ------------------------------------------------------------\n");
                continue;
            }
            if (!strncasecmp(l, "X-Attachments:", 14)) {
                char *p = l + 14;
                while (*p == ' ') p++;
                char *save = NULL;
                for (char *t = strtok_r(p, ";", &save); t && n_last_att < 16; t = strtok_r(NULL, ";", &save)) {
                    char *c = strrchr(t, ':');
                    long sz = 0;
                    if (c) { *c = 0; sz = atol(c + 1); }
                    snprintf(last_att[n_last_att], sizeof last_att[0], "%s", t);
                    printf("  Attachment [%d]: %s (%ld bytes)\n", n_last_att + 1, t, sz);
                    n_last_att++;
                }
            } else if (!strncasecmp(l, "Received:", 9)) {
                continue;
            } else {
                printf("  %s\n", l);
            }
        } else {
            printf("  %s\n", l);
        }
    }
    printf("  ------------------------------------------------------------\n");
    if (n_last_att) printf("  (use: save %s %s <filename|number> to download)\n", FOLDERS[fi], num);
}

/* ---------------- save attachment ---------------- */
static void cmd_save(const char *fo, const char *num, const char *which, const char *dir)
{
    int fi;
    mi_t *m = pick(fo, num, &fi);
    if (!m) return;
    char name[128];
    snprintf(name, sizeof name, "%s", which);
    if (isdigit((unsigned char)which[0])) {
        int k = atoi(which);
        if (k >= 1 && k <= n_last_att) snprintf(name, sizeof name, "%s", last_att[k - 1]);
        else { printf("  run 'read %s %s' first to see attachment numbers\n", fo, num); return; }
    }
    if (sendcmd("GETATT %s %s %s", FOLDERS[fi], m->id, name) != 250) { printf("  error: %s\n", resp); return; }
    long size = atol(resp + 4);
    mkpath(dir);
    char path[512];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "wb");
    char buf[65536];
    long left = size;
    while (left > 0) {
        size_t k = left > (long)sizeof buf ? sizeof buf : (size_t)left;
        if (conn_read_exact(&C, buf, k) < 0) { printf("  download interrupted\n"); if (f) fclose(f); return; }
        if (f) fwrite(buf, 1, k, f);
        left -= (long)k;
    }
    if (f) fclose(f);
    printf("  saved %s (%ld bytes)\n", path, size);
}

/* ---------------- compose ---------------- */
static int add_rcpts(const char *type, char *list)
{
    int ok = 0;
    char *save = NULL;
    for (char *t = strtok_r(list, ", ;", &save); t; t = strtok_r(NULL, ", ;", &save)) {
        if (!valid_addr(t, NULL, NULL)) { printf("  invalid address '%s' (format: user#domain)\n", t); return -1; }
        if (sendcmd("RCPT %s:<%s>", type, t) != 250) { printf("  %s: %s\n", t, resp); return -1; }
        ok++;
    }
    return ok;
}

static void cmd_compose(void)
{
    char to[1024], cc[1024], bcc[1024], subj[512], line[4096];
    printf("\n  ---- New Message ----\n");
    if (!prompt("  To  : ", to, sizeof to)) return;
    if (!prompt("  Cc  : ", cc, sizeof cc)) return;
    if (!prompt("  Bcc : ", bcc, sizeof bcc)) return;
    if (!prompt("  Subject: ", subj, sizeof subj)) return;

    if (sendcmd("MAIL FROM:<%s>", self) != 250) { printf("  error: %s\n", resp); return; }
    int total = 0, r;
    if ((r = add_rcpts("TO", to)) < 0) goto abort_msg;
    total += r;
    if ((r = add_rcpts("CC", cc)) < 0) goto abort_msg;
    total += r;
    if ((r = add_rcpts("BCC", bcc)) < 0) goto abort_msg;
    total += r;
    if (total == 0) { printf("  no recipients\n"); goto abort_msg; }

    for (;;) {
        char path[512];
        if (!prompt("  Attach file path (blank = done): ", path, sizeof path)) break;
        if (!path[0]) break;
        struct stat st;
        FILE *f = fopen(path, "rb");
        if (!f || stat(path, &st) < 0) { printf("  cannot open %s\n", path); if (f) fclose(f); continue; }
        const char *base = strrchr(path, '/');
        base = base ? base + 1 : path;
        char name[128];
        snprintf(name, sizeof name, "%s", base);
        sanitize_name(name);
        if (sendcmd("ATTACH %s %ld", name, (long)st.st_size) != 354) { printf("  error: %s\n", resp); fclose(f); continue; }
        char buf[65536];
        size_t n;
        while ((n = fread(buf, 1, sizeof buf, f)) > 0)
            if (conn_write_all(&C, buf, n) < 0) break;
        fclose(f);
        if (conn_readline(&C, resp, sizeof resp) < 0 || atoi(resp) != 250) { printf("  attach failed: %s\n", resp); goto abort_msg; }
        printf("  attached %s (%ld bytes)\n", name, (long)st.st_size);
    }

    printf("  Body (finish with a single '.' on its own line):\n");
    size_t cap = 8192, len = 0;
    char *text = malloc(cap);
    len = (size_t)snprintf(text, cap, "Subject: %s\n\n", subj);
    while (prompt("  > ", line, sizeof line)) {
        if (!strcmp(line, ".")) break;
        size_t ll = strlen(line);
        while (len + ll + 2 > cap) { cap *= 2; text = realloc(text, cap); }
        memcpy(text + len, line, ll);
        len += ll;
        text[len++] = '\n';
    }
    if (sendcmd("DATA") != 354) { printf("  error: %s\n", resp); free(text); goto abort_msg; }
    conn_send_text(&C, text, len);
    free(text);
    if (conn_readline(&C, resp, sizeof resp) < 0) return;
    printf("  %s\n", atoi(resp) == 250 ? "Message sent." : resp);
    return;

abort_msg:
    sendcmd("RSET");
    printf("  Message not sent.\n");
}

static void cmd_search(const char *text)
{
    if (sendcmd("SEARCH %s", text) != 211) { printf("  error: %s\n", resp); return; }
    printf("\n  == Search results for \"%s\" (%s) ==\n", text, resp + 4);
    char line[4096];
    while (conn_readline(&C, line, sizeof line) >= 0) {
        if (!strcmp(line, ".")) break;
        char *f[4];
        char *p = line;
        int k;
        for (k = 0; k < 4; k++) {
            f[k] = p;
            char *q = strchr(p, '|');
            if (!q) break;
            *q = 0;
            p = q + 1;
        }
        if (k < 4) continue;
        printf("  [%s] %-22.22s %-20.20s %s\n", f[0], f[2], strlen(f[3]) > 5 ? f[3] + 5 : f[3], p);
    }
}

static void help(void)
{
    printf("\n  folders                          show folder pane with counts\n"
           "  list [Inbox|Sent|Trash]          list messages (default Inbox)\n"
           "  read <folder> <n>                open message n\n"
           "  save <folder> <n> <name|#> [dir] download attachment (default dir: downloads)\n"
           "  compose                          write and send a message (To/Cc/Bcc/attachments)\n"
           "  del <folder> <n>                 move to Trash (or delete permanently from Trash)\n"
           "  search <text>                    search all folders\n"
           "  quit\n");
}

static void read_password(char *pw, size_t n)
{
    struct termios old, nw;
    int tty = isatty(0);
    printf("Password: ");
    fflush(stdout);
    if (tty) { tcgetattr(0, &old); nw = old; nw.c_lflag &= ~(tcflag_t)ECHO; tcsetattr(0, TCSANOW, &nw); }
    if (!fgets(pw, (int)n, stdin)) pw[0] = 0;
    if (tty) { tcsetattr(0, TCSANOW, &old); printf("\n"); }
    pw[strcspn(pw, "\r\n")] = 0;
}

int main(int argc, char **argv)
{
    const char *host = "127.0.0.1";
    int port = 2525, use_tls = 0, opt;
    char pass[128] = "";
    self[0] = 0;
    while ((opt = getopt(argc, argv, "s:p:u:w:T")) != -1) {
        switch (opt) {
        case 's': host = optarg; break;
        case 'p': port = atoi(optarg); break;
        case 'u': snprintf(self, sizeof self, "%s", optarg); break;
        case 'w': snprintf(pass, sizeof pass, "%s", optarg); break;
        case 'T': use_tls = 1; break;
        default:
            fprintf(stderr, "usage: %s -s server -p port [-u user#domain] [-w password] [-T]\n", argv[0]);
            return 1;
        }
    }
    int interactive = !self[0];
    if(interactive) use_tls=1;
    else if(!pass[0]) read_password(pass,sizeof pass);

    int fd = tcp_connect(host, port);
    if (fd < 0) { fprintf(stderr, "cannot connect to %s:%d\n", host, port); return 1; }
    conn_init(&C, fd);
    if (conn_readline(&C, resp, sizeof resp) < 0 || resp[0] != '2') { fprintf(stderr, "bad greeting: %s\n", resp); return 1; }
    if (sendcmd("HELO mailclient") != 250) { fprintf(stderr, "HELO failed: %s\n", resp); return 1; }
    if (use_tls) {
        cctx = tls_client_ctx();
        if (sendcmd("STARTTLS") != 220) { fprintf(stderr, "STARTTLS refused: %s\n", resp); return 1; }
        if (conn_tls_connect(&C, cctx) < 0) { fprintf(stderr, "TLS handshake failed\n"); return 1; }
        if (sendcmd("HELO mailclient") != 250) { fprintf(stderr, "HELO failed: %s\n", resp); return 1; }
    }
    if(interactive) {
        char choice[32], name[192];
        for(;;) {
            puts("\n=== MiniMail ===\n1. Sign Up\n2. Login\n3. Exit");
            if(!prompt("Choice: ",choice,sizeof choice) || !strcmp(choice,"3")) { conn_close(&C); return 0; }
            if(strcmp(choice,"1") && strcmp(choice,"2")) continue;
            if(!prompt("Username or email: ",name,sizeof name)) return 1;
            if(strchr(name,'#')) snprintf(self,sizeof self,"%s",name);
            else { if(strlen(name)>63) { puts("Invalid username"); continue; } snprintf(self,sizeof self,"%s#case4.hcl.com",name); }
            if(!valid_addr(self,NULL,NULL)) { puts("Invalid email ID"); continue; }
            printf("Email: %s\n",self);
            read_password(pass,sizeof pass);
            if(!pass[0]) { puts("Password required"); continue; }
            int code=sendcmd(!strcmp(choice,"1") ? "SIGNUP %s %s" : "AUTH %s %s",self,pass);
            OPENSSL_cleanse(pass,sizeof pass);
            puts(resp);
            if(code==235) break;
            if(code<0) return 1;
        }
    } else if (sendcmd("AUTH %s %s", self, pass) != 235) { fprintf(stderr, "Login failed: %s\n", resp); return 1; }


    printf("\n=====================================================================\n");
    printf("  MiniMail   |  %s  |  %s:%d  |  %s\n", self, host, port,
           C.ssl ? SSL_get_version(C.ssl) : "no TLS (plain TCP)");
    printf("=====================================================================\n");
    show_folders();
    show_list(0);

    char line[1024];
    while (prompt("\nmail> ", line, sizeof line)) {
        char *save = NULL;
        char *cmd = strtok_r(line, " ", &save);
        if (!cmd) continue;
        char *a1 = strtok_r(NULL, " ", &save);
        char *a2 = strtok_r(NULL, " ", &save);
        char *a3 = strtok_r(NULL, " ", &save);
        char *a4 = strtok_r(NULL, " ", &save);
        if (!strcasecmp(cmd, "quit") || !strcasecmp(cmd, "exit")) break;
        else if (!strcasecmp(cmd, "help")) help();
        else if (!strcasecmp(cmd, "folders")) show_folders();
        else if (!strcasecmp(cmd, "list")) {
            int fi = a1 ? fidx(a1) : 0;
            if (fi < 0) printf("  unknown folder\n"); else show_list(fi);
        } else if (!strcasecmp(cmd, "read")) {
            if (a1 && a2) cmd_read(a1, a2); else printf("  usage: read <folder> <n>\n");
        } else if (!strcasecmp(cmd, "save")) {
            if (a1 && a2 && a3) cmd_save(a1, a2, a3, a4 ? a4 : "downloads");
            else printf("  usage: save <folder> <n> <filename|number> [dir]\n");
        } else if (!strcasecmp(cmd, "compose")) cmd_compose();
        else if (!strcasecmp(cmd, "del")) {
            int fi;
            mi_t *m = (a1 && a2) ? pick(a1, a2, &fi) : NULL;
            if (!a1 || !a2) printf("  usage: del <folder> <n>\n");
            else if (m) {
                sendcmd("DELE %s %s", FOLDERS[fi], m->id);
                printf("  %s\n", resp + 4);
            }
        } else if (!strcasecmp(cmd, "search")) {
            if (!a1) { printf("  usage: search <text>\n"); continue; }
            char q[512];
            snprintf(q, sizeof q, "%s%s%s%s%s%s%s", a1, a2 ? " " : "", a2 ? a2 : "", a3 ? " " : "",
                     a3 ? a3 : "", a4 ? " " : "", a4 ? a4 : "");
            cmd_search(q);
        } else printf("  unknown command (type 'help')\n");
    }
    sendcmd("QUIT");
    conn_close(&C);
    return 0;
}
