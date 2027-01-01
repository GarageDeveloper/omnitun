#!/bin/sh
# Accounts, then every server instance of servers/. 10.99.0.1 is reached
# through the route the split server pushes.
set -e
ip addr add 10.99.0.1/32 dev lo
mkdir -p /etc/anyconnect/users /var/log/anyconnect
cd /etc/anyconnect/users
for user in alice bob; do
    printf '%s-password\n%s-password\n' $user $user | ocpasswd -c passwd -g staff,admins $user
done
# The one-time codes of alice: HOTP, read with oathtool (run.sh).
printf 'HOTP/E/6 alice - %s\n' 3132333435363738393031323334353637383930 >users.otp
chown -R nobody:nogroup .
for conf in /etc/anyconnect/servers/*.conf; do
    nn=${conf##*/}
    sh /etc/anyconnect/instance.sh "${nn%%-*}" &
done
# An instance stopped by a scenario does not stop the others.
while :; do sleep 60 & wait $! || :; done
