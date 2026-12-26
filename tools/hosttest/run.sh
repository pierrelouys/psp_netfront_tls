#!/bin/sh
# Verification test on a PC (gcc, openssl, python3): builds wolfSSL with the
# PSP's settings plus user/trust.c and connects to local TLS servers.
#   tools/hosttest/run.sh <unpacked wolfSSL directory>
set -eu
R=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
W=$(CDPATH= cd -- "$1" && pwd)
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$T"' EXIT
cd "$T"
sed 's/SIZEOF_LONG 4/SIZEOF_LONG 8/; /define WOLFSSL_USER_IO/d' "$R/wolfcfg/user_settings.h" > user_settings.h
NAMES=$(sed -n '/^NAMES =/,/^OBJS/p' "$R/wolfssl.mk" | grep -v '^OBJS' | tr -d '\\)' |
  sed 's/^NAMES =//; s/\$(addprefix wolfcrypt\/src\/,//' | tr ' ' '\n' | grep . |
  sed '/\//!s/^/wolfcrypt\/src\//')
for n in $NAMES; do
  gcc -Os -w -DWOLFSSL_USER_SETTINGS -I. -I"$W" -include "$R/user/wolf_hooks.h" -c "$W/$n.c" -o "$(basename $n).o" &
done
wait
gcc -Os -DWOLFSSL_USER_SETTINGS -I. -I"$W" -I"$R/user" "$R/tools/hosttest/client.c" "$R/user/trust.c" ./*.o -o client -lm

ext() { printf '%s\n' "$@" > ext; }
ca() {   # name keytype issuer
  openssl req -newkey $2 -nodes -keyout $1.key -out $1.csr -subj "/CN=$1" 2>/dev/null
  ext basicConstraints=critical,CA:TRUE keyUsage=critical,keyCertSign
  if [ "$3" = self ]; then openssl x509 -req -in $1.csr -signkey $1.key -days 30 -extfile ext -out $1.pem 2>/dev/null
  else openssl x509 -req -in $1.csr -CA $3.pem -CAkey $3.key -CAcreateserial -days 30 -extfile ext -out $1.pem 2>/dev/null; fi
}
leaf() { # name keytype issuer host days
  openssl req -newkey $2 -nodes -keyout $1.key -out $1.csr -subj "/CN=$4" 2>/dev/null
  ext subjectAltName=DNS:$4 basicConstraints=CA:FALSE
  openssl x509 -req -in $1.csr -CA $3.pem -CAkey $3.key -CAcreateserial -days $5 -extfile ext -out $1.pem 2>/dev/null
}
EC384="ec -pkeyopt ec_paramgen_curve:P-384"
ca rroot rsa:4096 self; ca rint rsa:2048 rroot
ca eroot "$EC384" self; ca eint "$EC384" eroot
ca other rsa:2048 self
leaf good_rsa rsa:2048 rint good.test 30
leaf good_ec "$EC384" eint good.test 30
leaf wrong rsa:2048 rint other.test 30
leaf expired rsa:2048 rint good.test -1
leaf unknown rsa:2048 other good.test 30
openssl req -x509 -newkey rsa:2048 -nodes -keyout self.key -out self.pem -days 30 -subj /CN=good.test -addext subjectAltName=DNS:good.test 2>/dev/null

cp "$R/assets/ca_bundle.der" bundle.der
for c in rroot eroot; do openssl x509 -in $c.pem -outform DER >> bundle.der; done

port=14430; fail=0
t() {    # case chain expect(ok|refused) [host] [version]
  port=$((port+1))
  openssl s_server -accept $port -cert $1.pem -key $1.key ${2:+-cert_chain $2.pem} ${5:--tls1_3} -quiet >/dev/null 2>&1 &
  s=$!; sleep 0.4
  if ./client bundle.der $port ${4:-good.test} > out; then got=ok; else got=refused; fi
  kill $s 2>/dev/null || true
  if [ $got = $3 ]; then r=PASS; else r=FAIL; fail=1; fi
  echo "$r $1 ${4:-good.test} ${5:--tls1_3}: $got ($(tail -1 out))"
}
./client bundle.der 0 x || true
for v in -tls1_3 -tls1_2; do
  t good_rsa rint ok good.test $v
  t good_ec eint ok good.test $v
  t wrong rint refused good.test $v
  t expired rint refused good.test $v
  t unknown other refused good.test $v
  t self "" refused good.test $v
done
t good_rsa "" refused
t good_rsa rint refused 127.0.0.1
exit $fail
