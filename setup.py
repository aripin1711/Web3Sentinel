from setuptools import setup, find_packages

setup(
    name="web3-sentinel",
    version="0.1.0",
    description="Multi-agent blockchain security monitoring system",
    author="Web3Sentinel Team",
    license="MIT",
    package_dir={"": "src"},
    packages=find_packages(where="src"),
    python_requires=">=3.11",
    install_requires=[
        "pydantic>=2.0.0",
        "typer>=0.9.0",
        "rich>=13.0.0",
        "httpx>=0.25.0",
        "web3>=6.0.0",
        "pyyaml>=6.0",
        "numpy>=1.24.0",
        "scikit-learn>=1.3.0",
        "python-dotenv>=1.0.0",
    ],
    extras_require={
        "dev": [
            "pytest>=7.4.0",
            "pytest-asyncio>=0.21.0",
        ],
    },
    entry_points={
        "console_scripts": [
            "web3-sentinel=main:app",
        ],
    },
)
