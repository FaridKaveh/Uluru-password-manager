#include <fstream>
#include <iterator>
#include <string>

#define ENCRYPTED_FILE                                                         \
  "/home/farid/Documents/git/password_manager/data/encrypted_passwords"

std::string get_encrypted_contents() {
  std::ifstream infile;
  infile.open(ENCRYPTED_FILE);

  std::string contents;
  contents.assign(std::istreambuf_iterator<char>(infile),
                  std::istreambuf_iterator<char>());

  return contents;
}
