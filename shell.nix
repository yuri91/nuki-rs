{
  pkgs ? import <nixpkgs> { },
}:
pkgs.mkShell {
  packages = with pkgs; [
    cargo
    rustc
    clippy
    rustfmt
    rust-analyzer
    # btleplug talks to BlueZ over D-Bus
    pkg-config
    dbus
  ];
}
