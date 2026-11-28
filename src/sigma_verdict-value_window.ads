--  Copyright 2026 Ryan
--  SPDX-License-Identifier: Apache-2.0
--
--  P5 value_count state: caller-owned, bounded (tick, value) window.
--
--  Same D1 shape as Sigma_Verdict.Correlation: the caller owns one
--  Window per group, Observe appends, and Distinct_In_Window counts
--  distinct values in the half-open timeframe window. A full buffer
--  overwrites the oldest observation.

with Sigma_Verdict.Limits;
with Sigma_Verdict.Threshold;
with Sigma_Verdict.Time;

generic
   Max_Events       : Positive := Limits.Default_Correlation_Events;
   Max_Value_Length : Positive := Limits.Default_Correlation_Value_Length;
package Sigma_Verdict.Value_Window with SPARK_Mode is

   use type Time.Tick;

   subtype Tick is Time.Tick;
   subtype Span is Time.Span;
   subtype Compare_Kind is Threshold.Kind;

   type Value_Text is record
      Length : Natural := 0;
      Data   : String (1 .. Max_Value_Length) := [others => ' '];
   end record
     with Dynamic_Predicate => Value_Text.Length <= Max_Value_Length;

   type Value_Result is record
      Ok    : Boolean := False;
      Value : Value_Text;
   end record;

   function To_Value (S : String) return Value_Result
     with Post => (if To_Value'Result.Ok
                   then To_Value'Result.Value.Length = S'Length
                   else True);
   --  Bounded copy; Ok = False when S exceeds Max_Value_Length.

   function Same (A, B : Value_Text) return Boolean;
   --  Exact byte equality of the significant slices.

   type Observation is record
      Time  : Tick := 0;
      Value : Value_Text;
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

   procedure Observe (W : in out Window; Stamp : Tick; Value : Value_Text)
     with Pre  => W.Count = 0 or else Stamp >= W.Last,
          Post => W.Last = Stamp and then W.Count >= W.Count'Old;
   --  Appends (Stamp, Value) when ticks are monotonic; a full buffer
   --  overwrites the oldest observation.

   function In_Window (Stamp : Tick; Now : Tick; Length : Span)
      return Boolean renames Time.In_Window;

   function Distinct_In_Window
     (W : Window; Now : Tick; Length : Span) return Event_Count;
   --  Distinct retained values inside the half-open window. Values
   --  outside the window do not shadow values inside it.

   function Holds
     (C : Compare_Kind; Value : Natural; Limit : Natural)
      return Boolean renames Threshold.Holds;

   function Matches
     (W : Window; Now : Tick; Length : Span;
      C : Compare_Kind; Limit : Natural) return Boolean is
     (Holds (C, Distinct_In_Window (W, Now, Length), Limit));

end Sigma_Verdict.Value_Window;
