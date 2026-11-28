--  Copyright 2026 Ryan
--  SPDX-License-Identifier: Apache-2.0
--
--  P5 temporal state: caller-owned, bounded (tick, rule) window.
--
--  `temporal` needs every required rule present in the timeframe;
--  `temporal_ordered` needs them in the caller-supplied order.
--  Rule references are caller-assigned indices, so the core never
--  resolves names or ids.

with Sigma_Verdict.Limits;
with Sigma_Verdict.Time;

generic
   Max_Events : Positive := Limits.Default_Correlation_Events;
   Max_Rules  : Positive := Limits.Default_Correlation_Rules;
package Sigma_Verdict.Temporal_Window with SPARK_Mode is

   use type Time.Tick;

   subtype Tick is Time.Tick;
   subtype Span is Time.Span;

   subtype Rule_Index is Positive range 1 .. Max_Rules;
   subtype Rule_Count is Natural range 0 .. Max_Rules;

   type Rule_Set is array (Rule_Index) of Boolean;
   type Rule_Array is array (1 .. Max_Rules) of Rule_Index;

   type Observation is record
      Time : Tick := 0;
      Rule : Rule_Index := 1;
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

   procedure Observe (W : in out Window; Stamp : Tick; Rule : Rule_Index)
     with Pre  => W.Count = 0 or else Stamp >= W.Last,
          Post => W.Last = Stamp and then W.Count >= W.Count'Old;
   --  Appends (Stamp, Rule) for monotonic ticks; a full buffer
   --  overwrites the oldest observation.

   function In_Window (Stamp : Tick; Now : Tick; Length : Span)
      return Boolean renames Time.In_Window;

   function Physical (W : Window; N : Positive) return Positive
     with Pre  => N <= W.Count,
          Post => Physical'Result in 1 .. Max_Events;
   --  Maps chronological position N to the ring-buffer slot.

   function Observation_At (W : Window; N : Positive) return Observation
     with Pre => N <= W.Count;

   function Seen_Set
     (W : Window; Now : Tick; Length : Span) return Rule_Set;
   --  Rules with at least one retained observation in the window.

   function All_Seen
     (W : Window; Now : Tick; Length : Span;
      Required : Rule_Set) return Boolean;
   --  `temporal`: every required rule appears in the window.

   function Ordered
     (W : Window; Now : Tick; Length : Span;
      Req_Count : Rule_Count; Req : Rule_Array) return Boolean;
   --  `temporal_ordered`: the required rules appear in order within
   --  the window. Observations need not be consecutive, but a single
   --  observation cannot satisfy two required positions.

end Sigma_Verdict.Temporal_Window;
