FREE_THRESHOLD = 7500

def shipping_cost(subtotal):
    return 0 if subtotal >= FREE_THRESHOLD else 500
