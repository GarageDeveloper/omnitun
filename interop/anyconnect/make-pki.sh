#!/bin/sh
# Test certificates and keys, made once with openssl in the server image:
# a CA, the server certificate, one of another CA, client certificates
# with RSA and ECDSA P-256 keys (the user is the common name), one of the
# other CA. The client keys are also written as PKCS#8, next to the
# certificate's SHA-256: the interop client signs with them where the app
# uses the Keychain.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
[ -f "$here/pki/done" ] && exit
rm -rf "$here/pki"
mkdir -p "$here/pki"
docker run --rm -v "$here/pki:/pki" -w /pki --entrypoint sh "${IMAGE:-omnitun-anyconnect-ocserv}" -c '
set -e
subj="/O=omnitun interop"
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
        echo extendedKeyUsage=$5
        case $2 in *.*) echo subjectAltName=DNS:$2 ;; esac
    } >"$1.ext"
    openssl x509 -req -in "$1.csr" -CA "$4.pem" -CAkey "$4.key" -CAcreateserial -days 800 \
        -extfile "$1.ext" -out "$1.pem" 2>/dev/null
    rm "$1.csr" "$1.ext"
    openssl x509 -in "$1.pem" -outform der | openssl dgst -sha256 -r | cut -d" " -f1 >"$1.sha256"
}
ca ca "omnitun interop CA"
ca rogue-ca "someone else CA"
issue server vpn.omnitun.test rsa ca serverAuth
issue server-other vpn.omnitun.test p256 rogue-ca serverAuth
issue client-rsa alice rsa ca clientAuth
issue client-p256 alice p256 ca clientAuth
issue client-rogue alice p256 rogue-ca clientAuth
for key in client-*.key; do
    openssl pkcs8 -topk8 -nocrypt -in "$key" -outform der -out "${key%.key}.p8"
done
rm -f *.srl
chmod 644 *
touch done
'
