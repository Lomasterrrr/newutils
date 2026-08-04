#!/bin/sh
CFLAGS="-Wall -g -O0 -D_GNU_SOURCE"
case "$1" in
	# clean
	clean) rm -f *.o ping arping traceroute
	;;

	# compile
	*) 
	cc $CFLAGS -c src/base/*.c
	cc $CFLAGS -c src/*.c
	cc $CFLAGS if.o utils.o arping.o -o arping
	cc $CFLAGS cksum.o random.o if.o utils.o traceroute.o -o traceroute
	cc $CFLAGS cksum.o random.o if.o utils.o ping.o -o ping
        ;;
esac

