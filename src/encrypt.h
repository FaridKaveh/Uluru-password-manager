#ifndef ENCRYPT
#define ENCRYPT

#include <sodium.h>
#include <sodium/crypto_secretstream_xchacha20poly1305.h>
#include <string>

void get_key(unsigned char key[crypto_secretstream_xchacha20poly1305_KEYBYTES],
             std::string &passwd, std::string &source_file);

// void get_salt(unsigned char *salt, std::string &source_file,
//               bool first_encryption);

void get_salt_and_header(unsigned char *salt, unsigned char *header,
                         std::string &source_file);

void set_salt(std::string &source_dir, std::string &temp_dir);

int encrypt_file(
    std::string &target_file, std::string &source_file,
    const unsigned char key[crypto_secretstream_xchacha20poly1305_KEYBYTES]);

#endif
