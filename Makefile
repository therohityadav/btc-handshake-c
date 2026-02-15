CC = gcc
CFLAGS = -Wall -O2
LIBS = -lssl -lcrypto

all: btc-handshake

btc-handshake: main.c
	$(CC) $(CFLAGS) -o btc-handshake main.c $(LIBS)

clean:
	rm -f btc-handshake