"""A non-streaming chat request. The parent supplies the bearer token."""

from keyper import client


def main(prompt):
    messages = [
        {"role": "system", "content": "Reply in one short sentence."},
        {"role": "user", "content": prompt},
    ]
    response = client.request(messages=messages)
    return response["choices"][0]["message"]["content"]
