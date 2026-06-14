import mmh3

class BloomFilter:
    def __init__(self, size, num_hashes):
        self.size = size
        self.num_hashes = num_hashes
        self.bit_array = bytearray(size)

    def is_valid(self, input) -> bool:
        return isinstance(input, str) and len(input.strip()) > 0

    def add(self, item):
        if not self.is_valid(item):
            print(f"Недійсний пароль: '{item}'. Пароль повинен бути непорожнім рядком.")
            return
        
        for i in range(self.num_hashes):
            index = mmh3.hash(item, i) % self.size
            self.bit_array[index] = 1

    def contains(self, item):
        if not self.is_valid(item):
            return False

        for i in range(self.num_hashes):
            index = mmh3.hash(item, i) % self.size
            if self.bit_array[index] == 0:
                return False
        return True

def check_password_uniqueness(bloom_filter, passwords) -> dict:
    results = {}

    if not isinstance(passwords, (list, set, tuple)):
        passwords = [passwords]

    for password in passwords:
        if not bloom_filter.is_valid(password):
            results[password] = "недійсний пароль"
            continue

        if bloom_filter.contains(password):
            results[password] = "вже використаний"
        else:
            results[password] = "унікальний"
    return results

if __name__ == "__main__":
    # Ініціалізація фільтра Блума
    bloom = BloomFilter(size=1000, num_hashes=3)

    # Додавання існуючих паролів
    existing_passwords = ["password123", "admin123", "qwerty123"]
    for password in existing_passwords:
        bloom.add(password)

    # Перевірка нових паролів
    new_passwords_to_check = ["password123", "newpassword", "admin123", "guest", None, 1, ""]
    results = check_password_uniqueness(bloom, new_passwords_to_check)

    # Виведення результатів
    for password, status in results.items():
        print(f"Пароль '{password}' - {status}.")