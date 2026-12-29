def quota_days(tier):
    if tier == 'enterprise_trial':
        return 90
    return 14
