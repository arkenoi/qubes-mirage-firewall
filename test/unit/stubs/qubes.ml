(* The parts of mirage-qubes the firewall's packet path touches. QubesDB
   changes only when a test calls [commit]. *)
module DB = struct
  module KeyMap = Map.Make (String)
  type t = unit
  let commits : (string, string KeyMap.t) Hashtbl.t = Hashtbl.create 7
  let committed = Lwt_condition.create ()
  let commit root keys =
    Hashtbl.replace commits root keys;
    Lwt_condition.broadcast committed ()
  let after () _ = fst (Lwt.wait ())
  let rec got_new_commit () root last =
    match Hashtbl.find_opt commits root with
    | Some keys when not (KeyMap.equal String.equal keys last) -> Lwt.return keys
    | _ -> Lwt.bind (Lwt_condition.wait committed) (fun () -> got_new_commit () root last)
end

module Misc = struct
  let check_memory ?fraction:_ () = `Ok
end
