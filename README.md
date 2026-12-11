# ScanSquatch

ScanSquatch is a malware scanner for files in cloud object storage. It compares the SHA-256 hash of each new file with a database of known malware hashes. Then it adds a tag with the result to the file.

This repository contains the Python library and the command line interface (CLI). To deploy the scanner to AWS, use the [terraform-scansquatch-malware-protection](https://github.com/scansquatch/terraform-scansquatch-malware-protection) module.

## How it works

1. A file goes into an S3 bucket. The bucket sends an `Object Created` event to Amazon EventBridge.
2. An EventBridge rule sends the event to the scanner Lambda function.
3. The scanner gets the SHA-256 hash of the file.
4. The scanner compares the hash with the hashes in the DynamoDB malware table.
5. The scanner adds the `GuardDutyMalwareScanStatus` tag to the file. The tag value is the result:

| Value | Description |
| --- | --- |
| `NO_THREATS_FOUND` | The hash is not in the malware table. |
| `THREATS_FOUND` | The hash is in the malware table. |
| `FAILED` | The scan did not complete. |

The tag key is the same as the key from Amazon GuardDuty Malware Protection for S3. Bucket policies and automation that use this tag also work with ScanSquatch.

The Terraform module also deploys a seeder function. The seeder adds malware hashes from [MalwareBazaar](https://bazaar.abuse.ch/) to the malware table.

## Requirements

- Python 3.14
- [uv](https://docs.astral.sh/uv/)
- AWS credentials for the CLI commands. The tests do not need AWS credentials.

## Development

| Command | Result |
| --- | --- |
| `make install` | Installs the dependencies with uv. |
| `make test` | Runs the tests. |
| `make format` | Formats the code with [black](https://github.com/psf/black). |

The tests use [moto](https://github.com/getmoto/moto) mocks for S3 and DynamoDB. The tests do not connect to AWS.

## CLI

The CLI uses the AWS credentials from your environment. Run the CLI from the root of the repository:

```bash
uv run python -m scansquatch.cli --help
```

| Command | Description |
| --- | --- |
| `scan` | Scans one S3 object and tags it with the result. |
| `add-hash` | Adds a SHA-256 hash to the malware table. |
| `init-db` | Creates a malware table. Use it for tests. |
| `live-test` | Uploads a local file to S3, then scans it. |

All commands have the `--table` and `--region` options. The defaults are `malware-hashes` and `us-east-1`.

Examples:

```bash
# Add a hash to the malware table
uv run python -m scansquatch.cli add-hash --hash <sha256> --info "Test malware" --table malware-hashes

# Scan an S3 object
uv run python -m scansquatch.cli scan --bucket my-bucket --key my-file.txt --table malware-hashes
```

## Deploy to AWS

Use the [terraform-scansquatch-malware-protection](https://github.com/scansquatch/terraform-scansquatch-malware-protection) module. It deploys these resources:

- The scanner Lambda function
- The seeder Lambda function
- The DynamoDB malware table
- The EventBridge rule for `Object Created` events

Each bucket that you monitor must send its events to Amazon EventBridge. In Terraform, set `eventbridge = true` in the `aws_s3_bucket_notification` resource of the bucket.

## Project structure

| Path | Content |
| --- | --- |
| `scansquatch/core/` | The scanner and the interfaces for providers and databases |
| `scansquatch/providers/aws/` | The S3 storage provider |
| `scansquatch/db/` | The DynamoDB malware database |
| `scansquatch/services/` | The AWS scan service for Lambda and the CLI |
| `scansquatch/cli.py` | The CLI |
| `tests/` | The integration tests |

## Future support

- Google Cloud Storage
- Azure Blob Storage
