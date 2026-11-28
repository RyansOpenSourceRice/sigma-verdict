--  Copyright 2026 Ryan
--  SPDX-License-Identifier: Apache-2.0
--
--  P7 metric correlation state: caller-owned, bounded numeric window
--  for value_sum, value_avg and value_percentile. Same D1 shape as
--  Sigma_Verdict.Value_Window: Observe appends, and aggregates only
--  consider observations inside the half-open timeframe window.

with Sigma_Verdict.Limits;
with Sigma_Verdict.Threshold;
with Sigma_Verdict.Time;

generic
   Max_Events : Positive := Limits.Default_Correlation_Events;
package Sigma_Verdict.Metric_Window with SPARK_Mode is

   use type Time.Tick;

   subtype Tick is Time.Tick;
   subtype Span is Time.Span;
   subtype Compare_Kind is Threshold.Kind;
   subtype Number is Long_Long_Integer;

   subtype Percentile_Range is Natural range 1 .. 100;
   Default_Percentile : constant Percentile_Range := 50;

   type Observation is record
      Time  : Tick := 0;
      Value : Number := 0;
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

   procedure Observe (W : in out Window; Stamp : Tick; Value : Number)
     with Pre  => W.Count = 0 or else Stamp >= W.Last,
          Post => W.Last = Stamp and then W.Count >= W.Count'Old;
   --  Appends (Stamp, Value) when ticks are monotonic; a full buffer
   --  overwrites the oldest observation.

   function In_Window (Stamp : Tick; Now : Tick; Length : Span)
      return Boolean renames Time.In_Window;

   type Number_Result is record
      Ok    : Boolean := False;
      Value : Number := 0;
   end record;

   type Float_Result is record
      Ok    : Boolean := False;
      Value : Long_Float := 0.0;
   end record;

   function Sum_In_Window
     (W : Window; Now : Tick; Length : Span) return Number_Result;
   --  Sum of in-window values; Ok = False when the running sum would
   --  overflow Number.

   function Count_In_Window
     (W : Window; Now : Tick; Length : Span) return Event_Count;

   function Average_In_Window
     (W : Window; Now : Tick; Length : Span) return Float_Result;
   --  Arithmetic mean of in-window values; Ok = False when empty.

   function Percentile_In_Window
     (W : Window; Now : Tick; Length : Span;
      P : Percentile_Range := Default_Percentile) return Number_Result;
   --  Nearest-rank percentile (1 = minimum, 50 = median, 100 =
   --  maximum). Ok = False when the window is empty.

   function Holds
     (C : Compare_Kind; Value : Number; Limit : Number) return Boolean;
   function Holds
     (C : Compare_Kind; Value : Long_Float; Limit : Long_Float)
      return Boolean;

end Sigma_Verdict.Metric_Window;
