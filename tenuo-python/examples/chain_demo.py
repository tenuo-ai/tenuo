import os
import sys

# Ensure we can import tenuo
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from tenuo import Capability, Pattern, Range, SigningKey, configure


def main():
    # 1. Setup
    print("🔐 setting up keys...")
    root_key = SigningKey.generate()
    root_key = SigningKey.generate()
    # configure uses issuer_key, not root_key
    configure(issuer_key=root_key, dev_mode=True)

    manager_key = SigningKey.generate()
    intern_key = SigningKey.generate()

    # 2. Mint Root Warrant
    print("\n👑 Minting Root Warrant...")
    from tenuo import mint_sync

    with mint_sync(
        Capability("read_file", path=Pattern("/data/*")),
        Capability("search", query=Pattern("*"), max_results=Range(1, 1000)),
        ttl=3600,
    ) as root_warrant:
        # 3. Delegating to Manager
        print("\n👤 Delegating to Manager (narrowing scope)...")
        # Use grant method with bound warrant
        manager_warrant = root_warrant.bind(root_key).grant(
            to=manager_key.public_key,
            allow=[Capability("read_file", path=Pattern("/data/reports/*")), "search"],
            ttl=1800,
        )

        # 4. Delegating to Intern
        print("\n👶 Delegating to Intern (narrowing further)...")
        with manager_warrant.bind(manager_key) as mgr:
            intern_warrant = mgr.grant(
                to=intern_key.public_key,
                allow=[Capability("search", query=Pattern("*"), max_results=Range(1, 10))],
                ttl=300,
            )

        # 5. Visualize
        print("\n👀 The intern's warrant and the chain behind it:\n")
        print(intern_warrant.explain(include_chain=True))


if __name__ == "__main__":
    main()
