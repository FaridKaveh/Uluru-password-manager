#include "/home/farid/Documents/git/password_manager/src/utils.h"
#include <iostream>
#include <string>

int main() {
  std::string contents;

  contents = get_encrypted_contents();

  std::cout << contents << std::endl;

  return 0;
}
