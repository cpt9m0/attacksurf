#include <stdio.h>

static const char OPENSSL_BANNER[] = "OpenSSL 1.0.2k  26 Jan 2017";
static const char ZLIB_BANNER[] = "inflate 1.2.11 Copyright 1995-2017 Mark Adler";

int main(void) {
    printf("%s | %s\n", OPENSSL_BANNER, ZLIB_BANNER);
    return 0;
}
