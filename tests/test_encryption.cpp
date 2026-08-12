#include "/home/farid/Documents/git/password_manager/src/encrypt.h"
#include <iostream>

int main() {
  std::string encrypted_file =
      "/home/farid/Documents/git/password_manager/data/encrypted_f";
  std::string target_file =
      "/home/farid/Documents/git/password_manager/data/new_encrypted_f";

  unsigned char key[crypto_secretstream_xchacha20poly1305_KEYBYTES];

  std::string passwd;
  std::cout << "Enter a password: ";
  std::cin >> passwd;

  std::cout << std::endl;

  get_key(key, passwd, encrypted_file);
  encrypt_file(target_file, encrypted_file, key);

  return 0;
}
