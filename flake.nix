{
  description = "melee-handoff: Clean-room MEP-3 Session & Scenario Handoff";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    fenix = {
      url = "github:nix-community/fenix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      nixpkgs,
      fenix,
      ...
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-darwin"
      ];
      forEachSystem = nixpkgs.lib.genAttrs systems;
      devShellFor =
        system:
        let
          pkgs = import nixpkgs { inherit system; };
          fenixPackages = fenix.packages.${system};
          rustToolchain = fenixPackages.combine [
            (fenixPackages.stable.withComponents [
              "cargo"
              "clippy"
              "rust-src"
              "rustc"
              "rustfmt"
            ])
            fenixPackages.targets.wasm32-unknown-unknown.stable.rust-std
          ];
        in
        pkgs.mkShell {
          packages = [
            rustToolchain
            pkgs.git
            pkgs.rust-analyzer
          ];
          RUST_BACKTRACE = "1";
        };
    in
    {
      devShells = forEachSystem (system: {
        default = devShellFor system;
      });
    };
}
