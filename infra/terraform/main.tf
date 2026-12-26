locals {
  name = "winpolicy-lab"
  tags = { Project = local.name }

  hosts = !var.session_active ? [] : var.domain ? slice(["dc", "member", "dc2"], 0, var.controllers + 1) : ["server"]
}

resource "aws_vpc" "lab" {
  cidr_block           = "10.0.0.0/24"
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = local.name }
}

resource "aws_default_security_group" "locked" {
  vpc_id  = aws_vpc.lab.id
  ingress = []
  egress  = []
  tags    = { Name = "${local.name}-default" }
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = cidrsubnet(aws_vpc.lab.cidr_block, 1, 0)
  map_public_ip_on_launch = false
  tags                    = { Name = local.name }
}

resource "aws_internet_gateway" "lab" {
  vpc_id = aws_vpc.lab.id
  tags   = { Name = local.name }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.lab.id
  tags   = { Name = local.name }

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.lab.id
  }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

resource "aws_security_group" "lab" {
  name        = local.name
  description = "No inbound traffic, outbound HTTP and HTTPS only"
  vpc_id      = aws_vpc.lab.id
  ingress     = []
  tags        = { Name = local.name }
}

resource "aws_vpc_security_group_egress_rule" "web" {
  for_each = toset(["80", "443"])

  security_group_id = aws_security_group.lab.id
  ip_protocol       = "tcp"
  from_port         = tonumber(each.value)
  to_port           = tonumber(each.value)
  cidr_ipv4         = "0.0.0.0/0"
}

# Domain members use many ports, some of them dynamic. Only lab servers can join this group.
resource "aws_security_group" "domain" {
  name        = "${local.name}-domain"
  description = "All traffic between the servers of the lab domain"
  vpc_id      = aws_vpc.lab.id
  tags        = { Name = "${local.name}-domain" }

  ingress {
    description = "Lab domain"
    protocol    = "-1"
    from_port   = 0
    to_port     = 0
    self        = true
  }

  egress {
    description = "Lab domain"
    protocol    = "-1"
    from_port   = 0
    to_port     = 0
    self        = true
  }
}

# aws_instance has no launch-time tag specification for its primary ENI.
resource "aws_launch_template" "nic" {
  name = "${local.name}-nic"

  tag_specifications {
    resource_type = "network-interface"
    tags          = local.tags
  }
}

data "aws_ami" "windows" {
  count       = var.session_active ? 1 : 0
  owners      = ["amazon"]
  most_recent = true

  filter {
    name   = "name"
    values = ["Windows_Server-2022-Japanese-Full-Base-*"]
  }

  dynamic "filter" {
    for_each = var.ami_id[*]
    content {
      name   = "image-id"
      values = [filter.value]
    }
  }
}

resource "aws_instance" "lab" {
  count = length(local.hosts)

  ami                                  = data.aws_ami.windows[0].id
  instance_type                        = "t3.medium"
  iam_instance_profile                 = "winpolicy-lab-ec2"
  subnet_id                            = aws_subnet.public.id
  vpc_security_group_ids               = concat([aws_security_group.lab.id], var.domain ? [aws_security_group.domain.id] : [])
  associate_public_ip_address          = true
  instance_initiated_shutdown_behavior = "terminate"
  user_data                            = templatefile("${path.module}/user-data.ps1.tftpl", { ttl_minutes = var.ttl_minutes })
  tags                                 = { Name = "${local.name}-${local.hosts[count.index]}" }
  volume_tags                          = local.tags

  launch_template {
    id      = aws_launch_template.nic.id
    version = aws_launch_template.nic.latest_version
  }

  # T3 never receives launch credits, so "standard" would pin the first Windows
  # boot to the 20% baseline. Surplus credits are bounded by the short TTL.
  credit_specification {
    cpu_credits = "unlimited"
  }

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = 30
    encrypted             = true
    delete_on_termination = true
  }

  depends_on = [
    aws_route_table_association.public,
    aws_default_security_group.locked,
    aws_vpc_security_group_egress_rule.web,
  ]

  lifecycle {
    # Only the next session should pick up a new image or TTL.
    ignore_changes = [ami, user_data]
  }
}

output "instance_ids" {
  value = { for index, instance in aws_instance.lab : local.hosts[index] => instance.id }
}

output "ssm_commands" {
  value = [for instance in aws_instance.lab : "aws --profile winpolicy --region ap-northeast-1 ssm start-session --target ${instance.id}"]
}
