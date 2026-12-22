"""List recently pushed, non-archived public repositories owned by the user."""

from keyper import client


def main(limit="5"):
    if not limit.isascii() or not limit.isdecimal() or not 1 <= int(limit) <= 50:
        return {"error": "limit must be between 1 and 50"}

    count = int(limit)
    names = []
    for page in range(1, 6):
        rows = client.request(page=page)
        names.extend(row["full_name"] for row in rows if not row["archived"])
        if len(names) >= count or len(rows) < 30:
            break
    return {"repositories": names[:count]}
