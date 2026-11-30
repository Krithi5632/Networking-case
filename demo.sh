#!/bin/bash
# Non-destructive instructions for interactive demonstration.
cd "$(dirname "$0")" || exit 1
bash build.sh || exit 1
printf '%s\n' 'Start ./mailserver -c serverA.conf in another terminal.' 'Run ./mailclient and register two new usernames.' 'Login as the first user, type compose, and send to the second user.' 'Quit, login as the second user, and type list inbox.' 'Restart the server and login again to verify persistence.'
