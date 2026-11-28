--  Copyright 2026 Ryan
--  SPDX-License-Identifier: Apache-2.0
--
--  P5 state model: caller-owned, bounded event window.
--
--  D1 keeps the library stateless: the caller owns one Window per
--  group and passes it into Observe, then asks Count/Matches for the
--  current window. The window stores monotonic ticks only; the
--  boundary parses Sigma timeframes into ticks (seconds).
--
--  Capacity is the retention bound. Once full, Observe overwrites the
--  oldest tick (a ring buffer), so Count always reflects at most
--  Max_Events recent observations. Callers that need a hard error on
--  overflow can compare Count with Max_Events before observing.

with Sigma_Verdict.Limits;

generic
   Max_Events : Positive := Limits.Default_Correlation_Events;
package Sigma_Verdict.Correlation with SPARK_Mode is

   --  Monotonic tick (seconds in the default boundary mapping).
   type Tick is new Natural;

   --  Positive time span in ticks (Sigma timeframe).
   subtype Span is Positive;

   type Compare_Kind is (Cmp_GT, Cmp_GTE, Cmp_LT, Cmp_LTE, Cmp_EQ);

   type Observation is record
      Time : Tick := 0;
   end record;

   type Observation_Array is array (1 .. Max_Events) of Observation;

   subtype Event_Count is Natural range 0 .. Max_Events;

   type Window is record
      Events : Observation_Array := [others => <>];
      Count  : Event_Count := 0;
      Next   : Positive range 1 .. Max_Events := 1;
      Last   : Tick := 0;
   end record;

   function Empty_Window return Window is
     ((Events => [others => <>], Count => 0, Next => 1, Last => 0));

   procedure Clear (W : in out Window)
     with Post => W.Count = 0 and then W.Next = 1 and then W.Last = 0;
   --  Resets counts; Events stays stale but unreachable because every
   --  reader gates on W.Count.

   procedure Observe (W : in out Window; Time : Tick)
     with Pre  => W.Count = 0 or else Time >= W.Last,
          Post => W.Last = Time and then W.Count >= W.Count'Old;
   --  Appends Time. Ticks must be monotonic per window. When the
   --  buffer is full the oldest observation is overwritten.

   function In_Window (Time : Tick; Now : Tick; Length : Span) return Boolean is
     (Time <= Now
      and then (if Now >= Tick (Length) then Time > Now - Tick (Length)
                else True));
   --  Half-open window (Now - Length, Now], saturated at tick 0.

   function Count_In_Window
     (W : Window; Now : Tick; Length : Span) return Event_Count;
   --  Retained observations inside the half-open window.

   function Holds
     (C : Compare_Kind; Value : Event_Count; Threshold : Natural)
      return Boolean;
   --  Threshold test shared by every correlation type.

   function Matches
     (W : Window; Now : Tick; Length : Span;
      C : Compare_Kind; Threshold : Natural) return Boolean is
     (Holds (C, Count_In_Window (W, Now, Length), Threshold));

end Sigma_Verdict.Correlation;
