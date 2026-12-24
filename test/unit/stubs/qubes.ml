(* The parts of mirage-qubes the firewall's packet path touches. QubesDB is
   empty, and changes only when a test says so: [set] gives all its keys,
   [commit] those below one root. *)
module DB = struct
  module KeyMap = Map.Make (String)
  type t = unit
  let current = ref KeyMap.empty
  let changed : unit Lwt_condition.t = Lwt_condition.create ()
  let set keys = current := KeyMap.of_seq (List.to_seq keys); Lwt_condition.broadcast changed ()
  let bindings () = !current
  let rec after () seen =
    if KeyMap.equal String.equal seen !current then Lwt.bind (Lwt_condition.wait changed) (fun () -> after () seen)
    else Lwt.return !current
  let commits : (string, string KeyMap.t) Hashtbl.t = Hashtbl.create 7
  let committed = Lwt_condition.create ()
  let commit root keys =
    Hashtbl.replace commits root keys;
    Lwt_condition.broadcast committed ()
  let rec got_new_commit () root last =
    match Hashtbl.find_opt commits root with
    | Some keys when not (KeyMap.equal String.equal keys last) -> Lwt.return keys
    | _ -> Lwt.bind (Lwt_condition.wait committed) (fun () -> got_new_commit () root last)
  let write () _ _ = Lwt.return_unit
end

module Misc = struct
  let check_memory ?fraction:_ () = `Ok
end
