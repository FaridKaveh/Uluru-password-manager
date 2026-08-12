#include <iostream>
#include <ostream>
#include <sodium.h>
#include <sodium/crypto_pwhash.h>
#include <sodium/crypto_pwhash_argon2i.h>
#include <sodium/crypto_secretstream_xchacha20poly1305.h>
#include <sodium/randombytes.h>
#include <stdio.h>
#include <string>

#include "encrypt.h"

#define CHUNK_SIZE 4096

void get_salt_and_header(unsigned char *salt, unsigned char *header,
                         std::string &source_file) {

  size_t rlen_salt, rlen_header;

  FILE *source_f;
  source_f = fopen(source_file.c_str(), "rb");

  rlen_salt = fread(salt, 1, sizeof salt, source_f);
  rlen_header = fread(header, 1, sizeof header, source_f);

  fclose(source_f);

  if (rlen_salt != sizeof salt || rlen_header != sizeof header) {
    printf("WARNING: Corrupted salt or header (from get_salt_and_header)");
  }
}

void set_salt(std::string &source_dir, std::string &temp_dir) {
  printf("In set_salt \n");
  unsigned char salt[crypto_pwhash_SALTBYTES];
  randombytes_buf(salt, sizeof salt); /* set the salt */
  printf("salt made... \n");

  /* copy contents of the source file into a new temporary file with the salt at
   * its head */
  FILE *temp_f, *source_f;
  temp_f = fopen(temp_dir.c_str(), "wb");
  source_f = fopen(source_dir.c_str(), "rb");
  printf("files opened... \n");
  fwrite(salt, 1, sizeof salt, temp_f);

  int eof = feof(source_f);
  int rlen;

  unsigned char buf[CHUNK_SIZE];

  do {
    rlen = fread(buf, 1, sizeof buf, source_f);
    eof = feof(source_f);

    fwrite(buf, 1, sizeof buf, temp_f);

  } while (!eof);

  fclose(temp_f);
  fclose(source_f);
}

void get_salt(unsigned char *salt, std::string &source_file) {

  size_t rlen;

  FILE *source_f;
  source_f = fopen(source_file.c_str(), "rb");

  rlen = fread(salt, 1, sizeof salt, source_f);

  if (rlen != sizeof salt) {
    printf("WARNING: Corrupted salt (from get_salt).");
  }

  fclose(source_f);
}

void get_key(unsigned char key[crypto_secretstream_xchacha20poly1305_KEYBYTES],
             std::string &passwd, std::string &source_file) {

  unsigned char salt[crypto_pwhash_SALTBYTES];

  get_salt(salt, source_file);

  int res = crypto_pwhash(
      key, crypto_secretstream_xchacha20poly1305_KEYBYTES, passwd.c_str(),
      passwd.length(), salt, crypto_pwhash_OPSLIMIT_MODERATE,
      crypto_pwhash_MEMLIMIT_MODERATE, crypto_pwhash_ALG_DEFAULT);
}

int encrypt_file(
    std::string &target_file, std::string &source_file,
    const unsigned char key[crypto_secretstream_xchacha20poly1305_KEYBYTES]) {

  // have to read the salt from old encrypted file
  unsigned char salt[crypto_pwhash_SALTBYTES];

  unsigned char header[crypto_secretstream_xchacha20poly1305_HEADERBYTES];
  crypto_secretstream_xchacha20poly1305_state st;

  int ret = -1;

  unsigned char buf_in[CHUNK_SIZE];
  unsigned char
      buf_out[CHUNK_SIZE + crypto_secretstream_xchacha20poly1305_ABYTES];

  int eof;
  size_t rlen;
  unsigned char tag;

  FILE *target_f, *source_f;
  target_f = fopen(target_file.c_str(), "wb");
  source_f = fopen(source_file.c_str(), "rb");

  get_salt(salt, source_file);

  unsigned long long out_len;
  if (crypto_secretstream_xchacha20poly1305_init_push(&st, header, key) != 0) {
    std::printf("Could not initialise state.");
    goto ret;
  }

  fwrite(salt, 1, sizeof salt, target_f);
  fwrite(header, 1, sizeof header, target_f);

  do {
    rlen = fread(buf_in, 1, sizeof buf_in, source_f);
    eof = feof(source_f);

    tag = eof ? crypto_secretstream_xchacha20poly1305_TAG_FINAL : 0;
    if (crypto_secretstream_xchacha20poly1305_push(
            &st, buf_out, &out_len, buf_in, rlen, NULL, 0, tag) != 0) {
      std::printf("Encryption failed.");
      goto ret;
    }

    fwrite(buf_out, 1, (size_t)out_len, target_f);
  } while (!eof);
  ret = 0;

ret:
  fclose(source_f);
  fclose(target_f);
  return ret;
}
