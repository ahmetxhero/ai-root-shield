#!/usr/bin/env python3
"""
Setup script for AI Root Shield Python bindings
"""

from setuptools import setup, find_packages
import os

# Read README for long description
def read_readme():
    readme_path = os.path.join(os.path.dirname(__file__), 'README.md')
    if os.path.exists(readme_path):
        with open(readme_path, 'r', encoding='utf-8') as f:
            return f.read()
    return "AI Root Shield Python bindings for enterprise mobile security analysis"

setup(
    name="ai-root-shield",
    version="1.0.0",
    author="AI Root Shield Team",
    author_email="support@airootshield.com",
    description="Enterprise-grade mobile security analysis library - Python bindings",
    long_description=read_readme(),
    long_description_content_type="text/markdown",
    url="https://github.com/ahmetxhero/ai-root-shield",
    py_modules=["ai_root_shield"],
    classifiers=[
        "Development Status :: 5 - Production/Stable",
        "Intended Audience :: Developers",
        "Intended Audience :: Information Technology",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.7",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Topic :: Security",
        "Topic :: Software Development :: Libraries :: Python Modules",
    ],
    python_requires=">=3.7",
    install_requires=[
        "requests>=2.25.0",
    ],
    extras_require={
        "dev": [
            "pytest>=6.0",
            "pytest-cov>=2.0",
            "black>=21.0",
            "flake8>=3.8",
        ],
    },
    entry_points={
        "console_scripts": [
            "ai-root-shield=ai_root_shield:main",
        ],
    },
    keywords="security mobile android ios enterprise compliance fintech healthcare",
    project_urls={
        "Bug Reports": "https://github.com/ahmetxhero/ai-root-shield/issues",
        "Source": "https://github.com/ahmetxhero/ai-root-shield",
        "Documentation": "https://github.com/ahmetxhero/ai-root-shield/blob/main/README.md",
    },
)
