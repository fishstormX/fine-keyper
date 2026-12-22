"""Summarize the latest open merge requests without returning titles or authors."""

from keyper import client


def main(project):
    if not project.isascii() or not project.isdecimal() or int(project) < 1:
        return {"error": "Provide a positive numeric project ID"}

    rows = client.request(project=project)
    ready = [mr["iid"] for mr in rows if not mr["draft"]]
    return {"review_ids": ready, "drafts": len(rows) - len(ready)}
