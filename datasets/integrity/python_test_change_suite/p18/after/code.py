from math import fsum

def total_cost(prices, tax):
    total = fsum(prices)
    return total * (1 + tax)
