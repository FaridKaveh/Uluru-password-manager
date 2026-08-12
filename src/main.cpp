#include "encrypt.h"
#include <iostream>
#include <ostream>
#include <sodium.h>
#include <sodium/crypto_pwhash.h>
#include <sodium/crypto_secretstream_xchacha20poly1305.h>

int main(int argc, char *argv[]) {
  if (sodium_init() == -1) {
    return -1;
  }

  if (argc != 2) {
    std::cout << "Incorrect number of arguments" << std::endl;
  }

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

  } else if (*argv[1] == 'd') {
    /* do decryption stuff */
  } else if (*argv[1] == 'i') {
    /* setup encryption file for the first time */
    std::string dir =
        "/home/farid/Documents/git/password_manager/data/encrypted_f";
    set_salt(dir);
  }

  printf("Hello\n");
  return 0;
}
