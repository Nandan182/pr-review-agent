FREE_THRESHOLD = 5000

def shipping_cost(subtotal):
    return 0 if subtotal >= FREE_THRESHOLD else 500
