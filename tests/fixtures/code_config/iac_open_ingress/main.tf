resource "aws_security_group_rule" "open_ssh" {
  type              = "ingress"
  description       = "Open SSH to the world"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = "sg-0123456789abcdef0"
}
