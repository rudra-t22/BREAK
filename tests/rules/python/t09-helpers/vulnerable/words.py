import random


def six_signs():
    value = random.getrandbits(24)
    return f"{value:06x}"
