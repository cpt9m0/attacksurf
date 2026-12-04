resource "aws_s3_bucket" "private_data" {
  bucket = "acme-private-data"
}

resource "aws_s3_bucket_public_access_block" "private_data" {
  bucket                  = aws_s3_bucket.private_data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_security_group" "vpn_ssh" {
  name        = "vpn-ssh"
  description = "SSH from corporate VPN only"
  ingress {
    description = "VPN CIDR"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
