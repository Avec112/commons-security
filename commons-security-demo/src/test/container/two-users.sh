#!/usr/bin/env bash
# Tests the protection of key files that needs two users, which the JUnit tests cannot have. Needs Docker on Linux.
# Run it from any directory after "mvn verify". Another demo jar can be given as the argument.
# shellcheck disable=SC2011 # the file names are known
set -euo pipefail

if [ "${1:-}" != --in-container ]; then
    here=$(cd "$(dirname "$0")" && pwd)
    demo=$(cd "$here/../../.." && pwd)
    version=$(sed -n '/<parent>/,/<\/parent>/s:.*<version>\(.*\)</version>.*:\1:p' "$demo/pom.xml")
    jar=$(realpath "${1:-$demo/target/commons-security-demo-$version.jar}")
    [ -f "$jar" ] || { echo "Not found, run mvn verify first: $jar" >&2; exit 1; }
    exec docker run --rm --network none -v "$here:/test:ro" -v "$jar:/demo.jar:ro" \
        eclipse-temurin:17-jdk bash /test/two-users.sh --in-container
fi

# The kernel of the host decides this. Without it, the system follows the links, and the test does not show anything
if [ "$(cat /proc/sys/fs/protected_symlinks)" != 1 ]; then
    echo "fs.protected_symlinks must be 1 on the host" >&2
    exit 1
fi

OWNER=2001    # saves the keys
OTHER=2002    # another user on the same computer
GROUP=3000
failures=0

mkdir /classes
javac -proc:none -cp /demo.jar -d /classes /test/SaveKey.java

as() { local user=$1; shift; setpriv --reuid "$user" --regid "$user" --clear-groups "$@"; }
save() { java -cp /demo.jar:/classes SaveKey "$@"; }
export -f save

check() { # description, expected pattern, actual
    # shellcheck disable=SC2053
    if [[ $3 == $2 ]]; then
        echo "ok      $1"
    else
        echo "FAILED  $1"
        echo "        expected: $2"
        echo "        actual:   $3"
        failures=$((failures + 1))
    fi
}

new_directories() {
    rm -rf /shared /private
    mkdir -m 1777 /shared # like /tmp
    mkdir /private
    echo precious > /private/file
    chown -R $OWNER:$OWNER /private
}

for type in public secret; do
    for target in file missing; do
        new_directories
        as $OTHER ln -s /private/$target /shared/key
        check "$type key, link from another user to $target" "*AccessDeniedException*" \
            "$(as $OWNER bash -c "save $type /shared/key")"
        check "    nothing is written" "precious file" "$(cat /private/file) $(ls -A /private | xargs)"
    done

    new_directories
    as $OTHER ln -s /private/file /shared/key
    as $OWNER ln -s /shared/key /private/link
    check "$type key, own link to a link from another user" "*AccessDeniedException*" \
        "$(as $OWNER bash -c "save $type /private/link")"
    check "    nothing is written" "precious file link" "$(cat /private/file) $(ls -A /private | xargs)"

    new_directories
    as $OWNER ln -s /private/missing /shared/key
    check "$type key, own link in the shared directory" "saved" "$(as $OWNER bash -c "save $type /shared/key")"
    check "    the file is created, and the link is kept" "file missing /private/missing" \
        "$(ls -A /private | xargs) $(readlink /shared/key)"
done

for type in public secret; do
    new_directories
    check "$type key, new file in the shared directory" "saved" "$(as $OWNER bash -c "save $type /shared/key new")"
    check "    only the key is left" "key $OWNER" "$(ls -A /shared | xargs) $(stat -c '%u' /shared/key)"
    new_directories
    as $OTHER bash -c "echo other > /shared/key"
    check "$type key, a file from another user is not replaced" "*FileAlreadyExistsException*" \
        "$(as $OWNER bash -c "save $type /shared/key new")"
    check "    the file is kept" "other key" "$(cat /shared/key) $(ls -A /shared | xargs)"
done
new_public_key() {
    new_directories
    chown $OWNER:$GROUP /private/file
    chmod 664 /private/file
}

new_public_key
check "public key file with another group" "saved" \
    "$(setpriv --reuid $OWNER --regid $OWNER --groups $GROUP bash -c "save public /private/file")"
check "    the group and permissions are kept" "$OWNER:$GROUP 664" "$(stat -c '%u:%g %a' /private/file)"

new_public_key
check "public key file with a group that the user is not in" "*Operation not permitted*" \
    "$(as $OWNER bash -c "save public /private/file")"
check "    the old file is kept" "precious file $OWNER:$GROUP 664" \
    "$(cat /private/file) $(ls -A /private | xargs) $(stat -c '%u:%g %a' /private/file)"

if [ $failures != 0 ]; then
    echo "$failures failed"
    exit 1
fi
echo "All passed"
