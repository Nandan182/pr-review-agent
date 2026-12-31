def fee(zone):
    rates = {'domestic': 10, 'regional': 25}
    return rates.get(zone, 50)
