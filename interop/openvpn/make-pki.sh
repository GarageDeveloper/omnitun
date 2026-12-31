#!/bin/sh
# Test certificates and keys for the interop servers, made once with
# openssl and openvpn in the server image: a CA, the server certificate
# (EKU serverAuth), one without extended key usage (what remote-cert-tls
# server must refuse; with EKU clientAuth alone, TLS libraries refuse it
# before remote-cert-tls is checked), client certificates with RSA and
# ECDSA P-256 keys (EKU clientAuth), one from another CA, and the tls-auth
# and tls-crypt static keys (plus a tls-crypt key the server does not
# know), the tls-crypt-v2 server key and client keys: one with the default
# metadata, one with the longest, and one wrapped for another server, and
# a CA, a server and a client certificate for P-521 and for Ed25519. The
# client keys are also written as PKCS#8, next to the certificate's
# SHA-256: the interop client signs with them where the app uses the
# Keychain.
set -eu
here=$(cd "$(dirname "$0")" && pwd)

# Added on their own, never replacing the directory: it may date from
# before these keys.
v2_keys() {
    [ -f "$here/pki/v2-other.key" ] && return
    docker run --rm -v "$here/pki:/pki" -w /pki --entrypoint sh omnitun-interop-openvpn -c '
set -e
openvpn --genkey tls-crypt-v2-server v2-server.key
openvpn --genkey tls-crypt-v2-server v2-server-other.key
openvpn --tls-crypt-v2 v2-server.key --genkey tls-crypt-v2-client v2-client.key
openvpn --tls-crypt-v2 v2-server.key --genkey tls-crypt-v2-client v2-long.key \
    "$(head -c 733 /dev/zero | base64 -w0)"
openvpn --tls-crypt-v2 v2-server-other.key --genkey tls-crypt-v2-client v2-other.key
chmod 644 v2-*.key
'
}

# The same for certificates with other types of keys, each with its CA.
other_certificates() {
    [ -f "$here/pki/client-ed25519.sha256" ] && return
    docker run --rm -v "$here/pki:/pki" -w /pki --entrypoint sh omnitun-interop-openvpn -c '
set -e
subj="/C=CH/O=omnitun interop"
for type in p521 ed25519; do
    case $type in
    p521) newkey="-newkey ec -pkeyopt ec_paramgen_curve:P-521 -sha512" ;;
    ed25519) newkey="-newkey ed25519" ;;
    esac
    openssl req -x509 $newkey -nodes -keyout "ca-$type.key" -out "ca-$type.pem" -days 3650 \
        -subj "$subj/CN=omnitun interop $type CA" -addext basicConstraints=critical,CA:true \
        -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
    for side in server client; do
        name=$side-$type
        openssl req -new $newkey -nodes -keyout "$name.key" -subj "$subj/CN=$name" -out "$name.csr" 2>/dev/null
        printf "%s\n" basicConstraints=CA:false keyUsage=critical,digitalSignature \
            extendedKeyUsage=${side}Auth >"$name.ext"
        openssl x509 -req -in "$name.csr" -CA "ca-$type.pem" -CAkey "ca-$type.key" -CAcreateserial \
            $([ $type = p521 ] && echo -sha512) -days 1825 -extfile "$name.ext" -out "$name.pem" 2>/dev/null
        rm "$name.csr" "$name.ext"
    done
    openssl pkcs8 -topk8 -nocrypt -in "client-$type.key" -outform der -out "client-$type.p8"
    chmod 644 ./*-$type.*
    rm -f "ca-$type.srl"
    openssl x509 -in "client-$type.pem" -outform der | openssl dgst -sha256 -r | cut -d" " -f1 \
        >"client-$type.sha256"
    chmod 644 "client-$type.sha256"
done
'
}

if [ -f "$here/pki/tls-crypt-other.key" ]; then
    v2_keys
    other_certificates
    exit
fi
rm -rf "$here/pki"
mkdir -p "$here/pki"
docker run --rm -v "$here/pki:/pki" -w /pki --entrypoint sh omnitun-interop-openvpn -c '
set -e
subj="/C=CH/O=omnitun interop"
ca() { # name, common name
    openssl req -x509 -newkey rsa:3072 -nodes -keyout "$1.key" -out "$1.pem" -days 3650 \
        -subj "$subj/CN=$2" -addext basicConstraints=critical,CA:true \
        -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
}
issue() { # name, common name, key type (rsa or p256), ca, extended key usage
    case $3 in
    rsa) newkey="-newkey rsa:2048" usage=digitalSignature,keyEncipherment ;;
    p256) newkey="-newkey ec -pkeyopt ec_paramgen_curve:P-256" usage=digitalSignature ;;
    esac
    openssl req -new $newkey -nodes -keyout "$1.key" -subj "$subj/CN=$2" -out "$1.csr" 2>/dev/null
    {
        echo basicConstraints=CA:false
        echo keyUsage=critical,$usage
        [ "$5" = none ] || echo extendedKeyUsage=$5
        case $2 in *.*) echo subjectAltName=DNS:$2 ;; esac
    } >"$1.ext"
    openssl x509 -req -in "$1.csr" -CA "$4.pem" -CAkey "$4.key" -CAcreateserial -days 1825 \
        -extfile "$1.ext" -out "$1.pem" 2>/dev/null
    rm "$1.csr" "$1.ext"
    openssl x509 -in "$1.pem" -outform der | openssl dgst -sha256 -r | cut -d" " -f1 >"$1.sha256"
}
ca ca "omnitun interop CA"
ca rogue-ca "someone else CA"
issue server server.omnitun.test rsa ca serverAuth
issue server-noeku server-noeku.omnitun.test p256 ca none
issue client-rsa client-rsa rsa ca clientAuth
issue client-p256 client-p256 p256 ca clientAuth
issue client-rogue client-rogue p256 rogue-ca clientAuth
for key in client-*.key; do
    openssl pkcs8 -topk8 -nocrypt -in "$key" -outform der -out "${key%.key}.p8"
done
openvpn --genkey tls-auth tls-auth.key
openvpn --genkey tls-crypt tls-crypt.key
openvpn --genkey tls-crypt tls-crypt-other.key
rm -f *.srl
chmod 644 *
'
v2_keys
other_certificates
