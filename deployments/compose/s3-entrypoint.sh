#!/bin/sh
# Writes the S3 credential file from the environment, then starts SeaweedFS with the S3 gateway.
set -eu
printf '{"identities":[{"name":"apisec","credentials":[{"accessKey":"%s","secretKey":"%s"}],"actions":["Admin","Read","Write","List","Tagging"]}]}\n' \
  "$APISEC_S3_ACCESS_KEY" "$APISEC_S3_SECRET_KEY" > /tmp/s3.json
exec weed server -s3 -s3.config=/tmp/s3.json -dir=/data -volume.max=20 -ip.bind=0.0.0.0
