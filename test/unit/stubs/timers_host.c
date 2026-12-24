/*
 * What mirage-xen's main loop asks of Xen, for timers_test.ml: a clock that
 * goes on by a millisecond with every turn of the loop, and to the deadline
 * when the domain sleeps, and event channels with something pending at as
 * many turns as the test says.
 */
#include <stdint.h>
#include <caml/alloc.h>
#include <caml/mlvalues.h>

static int64_t now = 1;
static long busy;

value caml_get_monotonic_time(value v_unit)
{
    (void)v_unit;
    return caml_copy_int64(now);
}

value mirage_xen_evtchn_demux_pending(value v_unit)
{
    (void)v_unit;
    now += 1000000;
    if (busy == 0) return Val_false;
    busy--;
    return Val_true;
}

value mirage_xen_evtchn_block_domain(value v_deadline)
{
    if (now < Int64_val(v_deadline)) now = Int64_val(v_deadline);
    return Val_unit;
}

value timers_test_busy(value v_turns)
{
    busy = Long_val(v_turns);
    return Val_unit;
}
