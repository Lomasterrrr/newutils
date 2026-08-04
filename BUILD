#!/bin/sh
set -e

CC=${CC:-cc}
CFLAGS="-D_GNU_SOURCE"
LDFLAGS=""

build() {
	rm -f *.o
	$CC $CFLAGS -c src/base/*.c
	$CC $CFLAGS -c src/*.c
	$CC $CFLAGS $LDFLAGS if.o utils.o arping.o                      -o arping
	$CC $CFLAGS $LDFLAGS cksum.o random.o if.o utils.o traceroute.o -o traceroute
	$CC $CFLAGS $LDFLAGS cksum.o random.o if.o utils.o ping.o       -o ping
}

case "$1" in
	clean)
		rm -f *.o ping arping traceroute
		;;
	debug)
		SAN="-fsanitize=address,undefined -fno-omit-frame-pointer -fno-common"
		CFLAGS="$CFLAGS -Wall -Wextra -g -O0 $SAN -fno-sanitize-recover=undefined -DDEBUG"
		LDFLAGS="$SAN"
		build
		;;
	*)
		CFLAGS="$CFLAGS -O2"
		build
		;;
esac
