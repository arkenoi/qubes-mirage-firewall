(* Put before the library's netif.ml for the unit tests: a buffer that memory
   is too short for, or that a heap full of holes has no room for. *)
module Cstruct = struct
  include Cstruct
  let asked n = if !Xen_os.Memory.refuse n then raise Out_of_memory
  let create n = asked n; create n
  let create_unsafe n = asked n; create_unsafe n
end

# 1 "duniverse/mirage-net-xen/lib/netif.ml"
