# Password hashing settings (Argon2id, SRS M01-05).

from django.contrib.auth.hashers import Argon2PasswordHasher


class Argon2idHasher(Argon2PasswordHasher):
    # SRS M01-05: Argon2id with at least 64 MiB of memory and 3 passes. Django's
    # default is 2 passes, so existing hashes are upgraded the next time each user signs in.
    time_cost = 3
    memory_cost = 65536  # KiB
