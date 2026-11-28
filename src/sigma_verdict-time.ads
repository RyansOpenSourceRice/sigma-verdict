--  Copyright 2026 Ryan
--  SPDX-License-Identifier: Apache-2.0
--
--  Shared correlation time base. The boundary maps Sigma timeframes to
--  seconds; callers advance ticks monotonically per window.

package Sigma_Verdict.Time with SPARK_Mode is

   type Tick is new Natural;

   --  Positive time span in ticks (Sigma timeframe).
   subtype Span is Positive;

   function In_Window (Time : Tick; Now : Tick; Length : Span)
      return Boolean is
     (Time <= Now
      and then (if Now >= Tick (Length) then Time > Now - Tick (Length)
                else True));
   --  Half-open window (Now - Length, Now], saturated at tick 0.

end Sigma_Verdict.Time;
