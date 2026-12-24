# AWS Account Security Auditor

## Project Overview

The AWS Account Security Auditor is a Python-based security tool developed using Boto3 (AWS SDK for Python) to identify common security misconfigurations within an AWS account.

The tool automates checks across Amazon S3 and AWS IAM, helping identify potential security risks relating to S3 public access protection and unused or outdated IAM access keys.

## Why I Created This Project

I created this project to develop my practical understanding of AWS cloud security and explore how Python can be used to automate security auditing tasks.

My aim was to move beyond learning AWS security concepts theoretically and build a practical tool that interacts with real AWS services, retrieves security configurations, and identifies potential risks.

As I work towards becoming a Cloud Security Engineer, I wanted to gain hands-on experience with AWS security services, Python automation, and cloud security best practices.

## What the Tool Does

- **S3 Security Auditing:** Inspects S3 buckets and identifies those without all four Block Public Access settings enabled.
- **IAM Access Key Auditing:** Reviews IAM users' access keys and flags keys that have never been used or have not been used within a configurable timeframe.
- **Security Findings:** Collects and displays identified issues directly in the terminal.
- * Security Group Auditing: Lists the security groups in the configured region. Flagging inbound rules open to 0.0.0.0/0

## Practical Testing

To test the tool, I deliberately created an S3 bucket with public access protection not fully enabled.

I then executed the auditor against my AWS account, and it successfully identified the bucket and reported the security misconfiguration.

This demonstrated how Python and Boto3 can be used to automate AWS security checks and identify potential cloud security risks.

## Technologies & Skills

- Python
- Boto3 (AWS SDK for Python)
- Amazon S3
- AWS IAM
- AWS Security Auditing
- Cloud Security
- Python Automation
- Command-line Argument Parsing
- Amazon EC2 Security Groups

## Project Goal

This project represents part of my ongoing development in cloud security, with a focus on AWS security services, automation, and identifying cloud infrastructure misconfigurations.

**Author:** Obinna Mbazi  
**Field:** BSc Cybersecurity | Aspiring Cloud Security Engineer
