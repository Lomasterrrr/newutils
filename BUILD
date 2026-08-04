#!/bin/sh
set -e
CC=${CC:-cc}
CFLAGS=${CFLAGS:--Wall -O2}
LDFLAGS=${LDFLAGS:-}

case "$1" in
	clean)
		rm -f *.o ping arping traceroute .conftest.*
		;;
	*)
		rm -f *.o
		$CC $CFLAGS -c src/base/*.c
		$CC $CFLAGS -c src/*.c
		$CC $CFLAGS $LDFLAGS if.o utils.o arping.o                      -o arping
		$CC $CFLAGS $LDFLAGS cksum.o random.o if.o utils.o traceroute.o -o traceroute
		$CC $CFLAGS $LDFLAGS cksum.o random.o if.o utils.o ping.o       -o ping
		;;
esac
