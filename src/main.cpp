#include "encrypt.h"
#include <iostream>
#include <ostream>
#include <sodium.h>
#include <sodium/crypto_pwhash.h>
#include <sodium/crypto_secretstream_xchacha20poly1305.h>

int main(int argc, char *argv[]) {
  // if (sodium_init() == -1) {
  //   return -1;
  // }
  std::cout << sodium_init() << std::endl;
  if (*argv[1] == 'e') {
    std::string passwd;

    std::string data_dir;
    std::string encrypted_dir;

    std::cout << "Please enter password: ";
    std::cin >> passwd;

    std::cout << std::endl;
    std::cout << "Please enter the data file absolute path: ";
    std::cin >> data_dir;

    std::cout << std::endl;
    std::cout << "Please enter the encrypted file absolute path: ";
    std::cin >> encrypted_dir;

    std::string temp_dir("~/Documents/git/password_manager/tests/temp.txt");

    set_salt(data_dir, temp_dir);

    unsigned char key[crypto_secretstream_xchacha20poly1305_KEYBYTES];
    printf("Hello\n");
    get_key(key, passwd, temp_dir);

    encrypt_file(encrypted_dir, temp_dir, key);
  } else if (*argv[1] == 'd') {
    /* do decryption stuff */
  }

  printf("Hello\n");
  return 0;
}
