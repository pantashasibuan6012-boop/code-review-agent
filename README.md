# Code Review Agent

Automated code review system that analyzes pull requests for security vulnerabilities, performance issues, and code quality.

## Features
- Security vulnerability scanning
- Performance bottleneck detection
- Code style and quality checks
- Integration with GitHub PRs
- Configurable rules and severity levels

## Installation
```
pip install -r requirements.txt
```

## Usage
```
python main.py review ./src/
python main.py review pr --repo owner/name --pr 42
```

## License
MIT