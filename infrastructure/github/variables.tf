variable "owner" {
  type        = string
  description = "Existing GitHub owner login."
  nullable    = false
  validation {
    condition     = can(regex("^[A-Za-z0-9-]+$", var.owner))
    error_message = "Supply only the owner login."
  }
}

variable "repository" {
  type        = string
  description = "Existing repository name without the owner."
  nullable    = false
  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]+$", var.repository)) && !contains([".", ".."], var.repository)
    error_message = "Supply only the repository name."
  }
}

variable "reviewer_ids" {
  type        = set(number)
  description = "One to six independent deployment reviewers by numeric GitHub user ID."
  nullable    = false
  validation {
    condition = (
      length(var.reviewer_ids) >= 1 && length(var.reviewer_ids) <= 6 &&
      alltrue([for id in var.reviewer_ids : id > 0 && floor(id) == id])
    )
    error_message = "Choose one to six positive integer reviewer IDs."
  }
}

variable "distribution_enabled" {
  type        = bool
  description = "Enable manual publishing only after verifying all protections."
  default     = false
  nullable    = false
}

variable "solo_maintainer" {
  type        = bool
  description = "Allow merging a checked pull request without independent branch approval."
  default     = false
  nullable    = false
}

variable "manage_release_environments" {
  type        = bool
  description = "Manage release, recovery and image publication environments and their main branch policies."
  default     = false
  nullable    = false
}
