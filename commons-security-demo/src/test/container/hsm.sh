#!/usr/bin/env bash
# Tests signatures with keys that cannot leave an HSM, with SoftHSM. Needs Docker on Linux, and network to install SoftHSM.
# Run it from any directory after "mvn verify". Another demo jar can be given as the argument.
# JDK_IMAGE chooses the JDK, such as JDK_IMAGE=eclipse-temurin:25-jdk.
set -euo pipefail

if [ "${1:-}" != --in-container ]; then
    here=$(cd "$(dirname "$0")" && pwd)
    demo=$(cd "$here/../../.." && pwd)
    version=$(sed -n '/<parent>/,/<\/parent>/s:.*<version>\(.*\)</version>.*:\1:p' "$demo/pom.xml")
    jar=$(realpath "${1:-$demo/target/commons-security-demo-$version.jar}")
    [ -f "$jar" ] || { echo "Not found, run mvn verify first: $jar" >&2; exit 1; }
    exec docker run --rm -v "$here:/test:ro" -v "$jar:/demo.jar:ro" \
        "${JDK_IMAGE:-eclipse-temurin:17-jdk}" bash /test/hsm.sh --in-container
fi

apt-get update -qq
apt-get install -y -qq softhsm2 > /dev/null
softhsm2-util --init-token --free --label test --pin 1234 --so-pin 1234 > /dev/null

mkdir /hsm /classes
cat > /hsm/pkcs11.cfg <<CONFIG
name = SoftHSM
library = $(find /usr/lib -name libsofthsm2.so | head -n 1)
slotListIndex = 0
attributes(*,CKO_PRIVATE_KEY,*) = {
  CKA_SENSITIVE = true
  CKA_EXTRACTABLE = false
  CKA_SIGN = true
}
CONFIG

generate() { # alias, and the type of key
    local alias=$1; shift
    keytool -genkeypair -alias "$alias" -dname "CN=$alias" "$@" -keystore NONE -storetype PKCS11 -storepass 1234 \
        -addprovider SunPKCS11 -providerarg /hsm/pkcs11.cfg
}
generate rsa -keyalg RSA -keysize 3072
for curve in secp256r1 secp384r1 secp521r1; do
    generate $curve -keyalg EC -groupname $curve
done

javac -proc:none -cp /demo.jar -d /classes /test/HsmSignatures.java
for hsm in last first; do
    for bouncycastle in last first; do
        echo "HSM $hsm, BouncyCastle $bouncycastle"
        java -cp /demo.jar:/classes HsmSignatures $hsm $bouncycastle
    done
done
echo "All passed"
