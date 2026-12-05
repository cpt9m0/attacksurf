resource "aws_s3_bucket" "public_assets" {
  bucket = "acme-public-assets"
}

resource "aws_s3_bucket_acl" "public_assets" {
  bucket = aws_s3_bucket.public_assets.id
  acl    = "public-read"
}
