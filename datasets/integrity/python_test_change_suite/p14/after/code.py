def sort_records(records):
    return sorted(records, key=lambda item: (item["score"], item["name"]))
