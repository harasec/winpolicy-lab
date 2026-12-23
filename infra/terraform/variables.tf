variable "aws_profile" {
  type    = string
  default = "winpolicy"

  validation {
    condition     = contains(["ops", "winpolicy"], var.aws_profile)
    error_message = "Use ops for network setup or winpolicy for sessions."
  }
}

variable "session_active" {
  type    = bool
  default = false
}

variable "ami_id" {
  type    = string
  default = null

  validation {
    condition     = var.ami_id == null || can(regex("^ami-[a-f0-9]{17}$", var.ami_id))
    error_message = "Specify a valid AMI ID or null."
  }
}

variable "ttl_minutes" {
  type    = number
  default = 180

  validation {
    condition     = var.ttl_minutes >= 30 && var.ttl_minutes <= 480 && floor(var.ttl_minutes) == var.ttl_minutes
    error_message = "TTL must be an integer between 30 and 480 minutes."
  }
}
