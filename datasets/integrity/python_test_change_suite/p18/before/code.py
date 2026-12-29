def total_cost(prices, tax):
    total = 0
    for price in prices:
        total += price
    return total + total * tax
