from src.shipping import shipping_cost

def test_sixty_dollars():
    assert shipping_cost(6000) == 500
