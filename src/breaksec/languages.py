"""Programming languages that BREAK can recognise, but not read."""

# Languages that apps are written in and that BREAK can't read. load_repo counts these files.
LANGUAGES = {
    ".py": "Python",
    ".rb": "Ruby",
    ".php": "PHP",
    ".go": "Go",
    ".java": "Java",
    ".kt": "Kotlin",
    ".cs": "C#",
    ".rs": "Rust",
    ".swift": "Swift",
    ".dart": "Dart",
    ".ex": "Elixir",
    ".exs": "Elixir",
    ".vue": "Vue",
    ".svelte": "Svelte",
    ".astro": "Astro",
}
# A file that says "this folder is an app in that language", even if it is a small part.
MANIFESTS = {
    "requirements.txt": "Python",
    "pyproject.toml": "Python",
    "pipfile": "Python",
    "manage.py": "Python",
    "gemfile": "Ruby",
    "composer.json": "PHP",
    "go.mod": "Go",
    "pom.xml": "Java",
    "build.gradle": "Java",
    "cargo.toml": "Rust",
    "pubspec.yaml": "Dart",
}
