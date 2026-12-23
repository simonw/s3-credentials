def read_write(bucket, prefix="*", extra_statements=None, keys=None):
    statements = read_write_statements(bucket, prefix=prefix, keys=keys)
    if extra_statements:
        statements.extend(extra_statements)
    return wrap_policy(statements)


def _object_resources(bucket, prefix, keys):
    if keys:
        return ["arn:aws:s3:::{}/{}".format(bucket, key) for key in keys]
    if not prefix.endswith("*"):
        prefix += "*"
    return ["arn:aws:s3:::{}/{}".format(bucket, prefix)]


def read_write_statements(bucket, prefix="*", keys=None):
    # https://github.com/simonw/s3-credentials/issues/24
    return read_only_statements(bucket, prefix, keys=keys) + [
        {
            "Effect": "Allow",
            "Action": ["s3:PutObject", "s3:DeleteObject"],
            "Resource": _object_resources(bucket, prefix, keys),
        }
    ]


def read_only(bucket, prefix="*", extra_statements=None, keys=None):
    statements = read_only_statements(bucket, prefix=prefix, keys=keys)
    if extra_statements:
        statements.extend(extra_statements)
    return wrap_policy(statements)


def read_only_statements(bucket, prefix="*", keys=None):
    # https://github.com/simonw/s3-credentials/issues/23
    statements = []
    if keys:
        return [
            {
                "Effect": "Allow",
                "Action": [
                    "s3:GetObject",
                    "s3:GetObjectAcl",
                    "s3:GetObjectLegalHold",
                    "s3:GetObjectRetention",
                    "s3:GetObjectTagging",
                ],
                "Resource": _object_resources(bucket, prefix, keys),
            }
        ]
    if not prefix.endswith("*"):
        prefix += "*"
    if prefix != "*":
        statements.append(
            {
                "Effect": "Allow",
                "Action": ["s3:GetBucketLocation"],
                "Resource": ["arn:aws:s3:::{}".format(bucket)],
            }
        )
        statements.append(
            {
                "Effect": "Allow",
                "Action": ["s3:ListBucket"],
                "Resource": ["arn:aws:s3:::{}".format(bucket)],
                "Condition": {
                    "StringLike": {
                        # Note that prefix must end in / if user wants to limit to a folder
                        "s3:prefix": [prefix]
                    }
                },
            }
        )
    else:
        # We can combine s3:GetBucketLocation and s3:ListBucket into one
        statements.append(
            {
                "Effect": "Allow",
                "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
                "Resource": ["arn:aws:s3:::{}".format(bucket)],
            }
        )

    return statements + [
        {
            "Effect": "Allow",
            "Action": [
                "s3:GetObject",
                "s3:GetObjectAcl",
                "s3:GetObjectLegalHold",
                "s3:GetObjectRetention",
                "s3:GetObjectTagging",
            ],
            "Resource": ["arn:aws:s3:::{}/{}".format(bucket, prefix)],
        },
    ]


def write_only(bucket, prefix="*", extra_statements=None, keys=None):
    statements = write_only_statements(bucket, prefix=prefix, keys=keys)
    if extra_statements:
        statements.extend(extra_statements)
    return wrap_policy(statements)


def write_only_statements(bucket, prefix="*", keys=None):
    # https://github.com/simonw/s3-credentials/issues/25
    return [
        {
            "Effect": "Allow",
            "Action": ["s3:PutObject"],
            "Resource": _object_resources(bucket, prefix, keys),
        }
    ]


def wrap_policy(statements):
    return {"Version": "2012-10-17", "Statement": statements}


def bucket_policy_allow_all_get(bucket):
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowAllGetObject",
                "Effect": "Allow",
                "Principal": "*",
                "Action": ["s3:GetObject"],
                "Resource": ["arn:aws:s3:::{}/*".format(bucket)],
            }
        ],
    }
