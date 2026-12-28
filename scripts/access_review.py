"""Run with python -m scripts.access_review using a dedicated reviewer role."""

import argparse
import json

import boto3


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--alias", required=True, help="IAM-authorized reviewer Lambda alias ARN")
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("list")
    for command in ("certify", "flag-for-revocation"):
        sub = commands.add_parser(command)
        sub.add_argument("review_id")
        sub.add_argument("--reason", required=True)
    payload = vars(parser.parse_args())
    arn = payload.pop("alias")
    client = boto3.client("lambda")
    while True:
        response = client.invoke(FunctionName=arn, Payload=json.dumps(payload).encode())
        result = json.load(response["Payload"])
        if response.get("FunctionError"):
            raise SystemExit(result.get("errorMessage", "Review failed"))
        if payload["action"] != "list":
            print(json.dumps(result))
            if payload["action"] == "flag-for-revocation":
                print("Flag recorded. Complete admin revocation per docs/access-reviews.md and verify removal.")
            return
        for item in result["items"]:
            print(json.dumps(item))
        if not result["cursor"]:
            return
        payload["cursor"] = result["cursor"]


if __name__ == "__main__":
    main()
