(* mirage >= 4.9.0 & < 4.12.0 *)
(* Copyright (C) 2017, Thomas Leonard <thomas.leonard@unikernel.com>
   See the README file for details. *)

(** Configuration for the "mirage" tool. *)

open Mirage

let main =
  main
    ~packages:
      [
        package "vchan" ~min:"4.0.2";
        package "cstruct";
        package "tcpip" ~min:"3.7.0";
        package ~min:"4.1.0" ~sublibs:[ "mirage" ] "arp";
        (* arp 4.1.0 fixes OSEC-2026-02 *)
        package ~min:"3.0.0" "ethernet";
        package "shared-memory-ring" ~min:"3.0.0";
        (* 2.2.0 is not released: this is the commit that patches/ are for, the
           backend of mirage-net-xen's pull request 121, which takes a client
           back that connects again *)
        package "mirage-net-xen" ~min:"2.2.0" ~pin_version:"2.2.0"
          ~pin:
            "git+https://github.com/arkenoi/mirage-net-xen.git#a0da901e2a64f3b4b59a884d8e8b8135fb49f26d";
        package "ipaddr" ~min:"5.2.0";
        (* patches/ are for 2.0.1; 2.1.0 has only qrexec's protocol 4, that is
           Qubes 4.3's *)
        package "mirage-qubes" ~min:"2.0.1" ~max:"2.1.0";
        (* patches/ are for 2.4.0 *)
        package "xenstore" ~min:"2.4.0" ~max:"2.4.1";
        package ~min:"3.0.1" "mirage-nat";
        package "mirage-logs";
        package "mirage-xen" ~min:"9.0.1";
        package ~min:"6.4.0" "dns-client";
        package "pf-qubes";
      ]
    "Unikernel" job

let () = register "qubes-firewall" [ main ]
