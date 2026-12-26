variable "session_active" {
  type    = bool
  default = false
}

variable "domain" {
  description = "Start a domain controller and a member server instead of one server."
  type        = bool
  default     = false
}

variable "controllers" {
  description = "Number of domain controllers in a domain session."
  type        = number
  default     = 1

  validation {
    condition     = contains([1, 2], var.controllers)
    error_message = "Choose 1 or 2 domain controllers."
  }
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
