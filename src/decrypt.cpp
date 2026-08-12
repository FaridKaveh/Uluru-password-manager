#include <array>
#include <iostream>
#include <ostream>
#include <sodium.h>
#include <sodium/crypto_pwhash.h>
#include <sodium/crypto_pwhash_argon2i.h>
#include <sodium/crypto_secretstream_xchacha20poly1305.h>
#include <stdio.h>
#include <string>

#define CHUNK_SIZE 4096
#define HEADER_SIZE crypto_secretstream_xchacha20poly1305_HEADERBYTES

int get_key_and_header(
    unsigned char key[crypto_secretstream_xchacha20poly1305_KEYBYTES],
    unsigned char *header, const std::string &passwd,
    const std::string &encrypted_file) {

  int ret = -1;

  unsigned char salt[crypto_pwhash_argon2i_SALTBYTES];
  FILE *in_file;
  in_file = fopen(encrypted_file.c_str(), "rb");

  int rsalt = fread(salt, 1, crypto_pwhash_SALTBYTES, in_file);
  int rheader = fread(
      header, 1, crypto_secretstream_xchacha20poly1305_HEADERBYTES, in_file);

  if (rsalt != sizeof salt) {
    std::printf("Error: Corrupted salt. Cannot decrypt file.");
    goto ret;
  }
  if (rheader != sizeof salt) {
    std::printf("Error: Corrupted header. Cannot decrypt file.");
    goto ret;
  }

  ret = crypto_pwhash(
      key, crypto_secretstream_xchacha20poly1305_KEYBYTES, passwd.c_str(),
      passwd.length(), salt, crypto_pwhash_OPSLIMIT_MODERATE,
      crypto_pwhash_MEMLIMIT_MODERATE, crypto_pwhash_ALG_DEFAULT);
ret:
  fclose(in_file);
  return ret;
}

std::string decrypt_file(const std::string &encrypted_file,
                         const std::string &passwd) {

  /* This function needs to read the header and salt from encrypted_file (with
   the help of get_key_and_header) and construct the key from these (again,
   through get_key_and_header). It must use the header and key returned by
   get_key_and_header to decrypt encrypted_file and return the plaintext as a
   string */
  std::string decrypted_string;

  unsigned char key[crypto_secretstream_xchacha20poly1305_KEYBYTES];

  unsigned char header[crypto_secretstream_xchacha20poly1305_HEADERBYTES];

  crypto_secretstream_xchacha20poly1305_state st;

  unsigned char
      buf_in[CHUNK_SIZE + crypto_secretstream_xchacha20poly1305_ABYTES];
  unsigned char buf_out[CHUNK_SIZE];

  unsigned long long out_len;
  size_t rlen;
  int eof;
  unsigned char tag;

  get_key_and_header(key, header, passwd, encrypted_file);

  FILE *in_file;
  in_file = fopen(encrypted_file.c_str(), "rb");
  // out_file = fopen(decrypted_file.c_str(), "wb");

  if (crypto_secretstream_xchacha20poly1305_init_pull(&st, header, key) != 0) {
    goto ret_seq;
  }
  do {
    rlen = fread(buf_in, 1, sizeof buf_in, in_file);
    eof = feof(in_file);

    if (crypto_secretstream_xchacha20poly1305_pull(
            &st, buf_out, &out_len, &tag, buf_in, rlen, NULL, 0) != 0) {
      goto ret_seq; /*  corrupted chunk */
    }
    if (tag == crypto_secretstream_xchacha20poly1305_TAG_FINAL) {
      if (!eof) {
        goto ret_seq; /* end of stream reached before eof */
      }
    } else {
      if (eof) {
        goto ret_seq; /* end of file reached before end of stream */
      }
    }
    // fwrite(buf_out, 1, (size_t)out_len, out_file);
    decrypted_string.append(reinterpret_cast<const char *>(buf_out),
                            sizeof buf_out);

  } while (!eof);

ret_seq:
  fclose(in_file);

  return decrypted_string;
}
