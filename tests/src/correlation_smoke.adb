with Ada.Text_IO;
with Sigma_Verdict.Boundary;
with Sigma_Verdict.Correlation;
with Sigma_Verdict.Correlation_Spec;
with Sigma_Verdict.Group_Keys;
with Sigma_Verdict.Metric_Window;
with Sigma_Verdict.Threshold;
with Sigma_Verdict.Temporal_Window;
with Sigma_Verdict.Time;
with Sigma_Verdict.Value_Window;

--  P5 state-model smoke: timeframe parsing + bounded window counting.
procedure Correlation_Smoke is

   package Corr is new Sigma_Verdict.Correlation (Max_Events => 4);
   package Values is new Sigma_Verdict.Value_Window
     (Max_Events => 4, Max_Value_Length => 8);
   package Metrics is new Sigma_Verdict.Metric_Window (Max_Events => 4);
   package Temporal is new Sigma_Verdict.Temporal_Window
     (Max_Events => 4, Max_Rules => 3);
   package Groups is new Sigma_Verdict.Group_Keys
     (Max_Groups => 2, Max_Key_Length => 8);
   use Corr;
   use Sigma_Verdict.Boundary;
   use Sigma_Verdict.Threshold;
   use type Sigma_Verdict.Time.Tick;
   use type Sigma_Verdict.Correlation_Spec.Kind;

   W : Window;
   CSpec : Sigma_Verdict.Correlation_Spec.Spec;

   procedure Check (Cond : Boolean; Name : String) is
   begin
      if not Cond then
         raise Program_Error with "FAILED: " & Name;
      end if;
   end Check;

   procedure Expect_Time (Text : String; Want : Natural) is
      T  : Natural;
      Ok : Boolean;
   begin
      Sigma_Verdict.Boundary.Parse_Timeframe (Text, T, Ok);
      Check (Ok and then T = Want, "timeframe " & Text);
   end Expect_Time;

   procedure Load_Corr
     (Path : String; Want : Load_Error := Load_Ok)
   is
      F      : Ada.Text_IO.File_Type;
      Text   : String (1 .. 4096);
      Last   : Natural := 0;
      Error  : Load_Error;
      Detail : Natural;
   begin
      Ada.Text_IO.Open (F, Ada.Text_IO.In_File, Path);
      while not Ada.Text_IO.End_Of_File (F) loop
         declare
            Line : constant String := Ada.Text_IO.Get_Line (F);
         begin
            exit when Last + Line'Length + 1 > Text'Last;
            Text (Last + 1 .. Last + Line'Length) := Line;
            Last := Last + Line'Length;
            Text (Last + 1) := ASCII.LF;
            Last := Last + 1;
         end;
      end loop;
      Ada.Text_IO.Close (F);
      Sigma_Verdict.Boundary.Load_Correlation
        (Text (1 .. Last), CSpec, Error, Detail);
      if Error /= Want then
         Ada.Text_IO.Put_Line
           ("UNEXPECTED CORRELATION LOAD: " & Load_Error'Image (Error) &
            " at" & Natural'Image (Detail));
         raise Program_Error with "correlation load failed: " & Path;
      end if;
   end Load_Corr;

   procedure Expect_Bad_Time (Text : String) is
      T  : Natural;
      Ok : Boolean;
   begin
      Sigma_Verdict.Boundary.Parse_Timeframe (Text, T, Ok);
      Check (not Ok and then T = 0, "bad timeframe " & Text);
   end Expect_Bad_Time;

begin
   Expect_Time ("30s", 30);
   Expect_Time ("5m", 300);
   Expect_Time ("1h", 3_600);
   Expect_Time ("1d", 86_400);
   Expect_Time ("2w", 1_209_600);
   Expect_Bad_Time ("");
   Expect_Bad_Time ("5");
   Expect_Bad_Time ("5x");
   Expect_Bad_Time ("0s");
   Expect_Bad_Time ("+5m");
   Expect_Bad_Time ("999999999999999999999h");
   Ada.Text_IO.Put_Line ("timeframe: parse checks passed");

   W := Empty_Window;
   Check (Count_In_Window (W, 100, 10) = 0, "empty window");
   Check (not Matches (W, 100, 10, Cmp_GT, 0), "empty no match");

   Observe (W, 10);
   Observe (W, 20);
   Observe (W, 30);
   Observe (W, 40);
   Check (W.Count = 4 and then W.Last = 40, "window full");
   Check (Count_In_Window (W, 40, 100) = 4, "window all retained");
   Check (Count_In_Window (W, 40, 25) = 3, "window span 25");

   --  Capacity 4: 50 overwrites the oldest (10), then 60 overwrites 20.
   Observe (W, 50);
   Check (W.Count = 4 and then W.Last = 50, "wrapped count");
   Check (Count_In_Window (W, 50, 100) = 4, "wrapped retained");
   Check (Count_In_Window (W, 50, 25) = 3, "wrapped span 25");

   Observe (W, 60);
   Check (Count_In_Window (W, 60, 20) = 2, "wrapped span 20");
   Check (Matches (W, 60, 20, Cmp_GT, 2) = False, "gt threshold");
   Check (Matches (W, 60, 20, Cmp_GTE, 2), "gte threshold");
   Check (Matches (W, 60, 20, Cmp_EQ, 2), "eq threshold");
   Check (Matches (W, 60, 20, Cmp_LT, 2) = False, "lt threshold");
   Check (Matches (W, 60, 20, Cmp_LTE, 2), "lte threshold");

   --  Saturating low edge: Now < span means every retained tick is in.
   Check (Count_In_Window (W, 5, 100) = 0, "future ticks excluded");
   Check (Count_In_Window (W, 60, 100) = 4, "all retained");

   Clear (W);
   Check (W.Count = 0 and then W.Last = 0, "clear");
   Check (Count_In_Window (W, 100, 10) = 0, "clear count");

   Ada.Text_IO.Put_Line ("window: count/match checks passed");

   declare
      VW : Values.Window;
      VA : constant Values.Value_Text := Values.To_Value ("alice").Value;
      VB : constant Values.Value_Text := Values.To_Value ("bob").Value;
      VC : constant Values.Value_Text := Values.To_Value ("carol").Value;
   begin
      Check (Values.To_Value ("toolongvalue").Ok = False,
             "value over capacity");
      Check (Values.Same (VA, VA), "value same");
      Check (not Values.Same (VA, VB), "value different");

      VW := Values.Empty_Window;
      Values.Observe (VW, 10, VA);
      Values.Observe (VW, 20, VB);
      Values.Observe (VW, 30, VA);
      Values.Observe (VW, 40, VC);
      Check (Values.Distinct_In_Window (VW, 40, 100) = 3,
             "distinct all");
      Check (Values.Distinct_In_Window (VW, 40, 25) = 3,
             "distinct span 25");
      Check (Values.Distinct_In_Window (VW, 40, 15) = 2,
             "distinct span 15");

      Values.Observe (VW, 50, VB);
      Check (Values.Distinct_In_Window (VW, 50, 100) = 3,
             "distinct wrapped");
      Check (Values.Distinct_In_Window (VW, 50, 20) = 2,
             "distinct wrapped span 20");
      Check (not Values.Matches (VW, 50, 20, Cmp_GT, 2),
             "value gt threshold");
      Check (Values.Matches (VW, 50, 20, Cmp_GTE, 2),
             "value gte threshold");

      Values.Clear (VW);
      Check (Values.Distinct_In_Window (VW, 50, 20) = 0,
             "value clear");
   end;
   Ada.Text_IO.Put_Line ("value window: distinct/match checks passed");

   declare
      TW  : Temporal.Window;
      Req : Temporal.Rule_Set;
      Seq : Temporal.Rule_Array := [1, 2, 3];
   begin
      TW := Temporal.Empty_Window;
      Req := [others => False];
      Check (Temporal.All_Seen (TW, 100, 10, Req), "temporal empty set");
      Check (Temporal.Ordered (TW, 100, 10, 0, Seq), "ordered empty");

      Temporal.Observe (TW, 10, 1);
      Temporal.Observe (TW, 20, 2);
      Temporal.Observe (TW, 30, 3);
      Temporal.Observe (TW, 40, 1);

      Req (1) := True;
      Req (2) := True;
      Check (Temporal.All_Seen (TW, 40, 100, Req), "temporal 1+2");
      Req (3) := True;
      Check (Temporal.All_Seen (TW, 40, 100, Req), "temporal 1+2+3");
      Req (1) := False;
      Check (Temporal.All_Seen (TW, 40, 15, Req) = False,
             "temporal 2+3 outside span");

      Seq := [1, 2, 3];
      Check (Temporal.Ordered (TW, 40, 100, 3, Seq), "ordered 1,2,3");
      Check (Temporal.Ordered (TW, 40, 15, 3, Seq) = False,
             "ordered outside span");
      Seq := [1, 3, 2];
      Check (Temporal.Ordered (TW, 40, 100, 3, Seq) = False,
             "ordered 1,3,2");
      Seq := [2, 1, 1];
      Check (Temporal.Ordered (TW, 40, 100, 2, Seq), "ordered 2,1");

      --  Ring wrap: 50 overwrites 10; logical order is 20, 30, 40, 50.
      Temporal.Observe (TW, 50, 2);
      Check (Temporal.Observation_At (TW, 1).Rule = 2, "wrap first");
      Check (Temporal.Observation_At (TW, 4).Rule = 2, "wrap last");
      Req := [others => True];
      Check (Temporal.All_Seen (TW, 50, 100, Req), "wrap all seen");
      Seq := [2, 3, 1];
      Check (Temporal.Ordered (TW, 50, 100, 3, Seq), "wrap ordered 2,3,1");
      Seq := [1, 2, 3];
      Check (Temporal.Ordered (TW, 50, 100, 3, Seq) = False,
             "wrap ordered 1,2,3");

      Temporal.Clear (TW);
      Req := [others => False];
      Check (Temporal.All_Seen (TW, 100, 10, Req), "temporal clear");
   end;
   Ada.Text_IO.Put_Line ("temporal window: seen/ordered checks passed");

   declare
      GT   : Groups.Table;
      K1   : constant Groups.Key_Text := Groups.To_Key ("user1").Value;
      K2   : constant Groups.Key_Text := Groups.To_Key ("user2").Value;
      K3   : constant Groups.Key_Text := Groups.To_Key ("user3").Value;
      Slot : Natural;
      Ok   : Boolean;
   begin
      Check (Groups.To_Key ("toolongkey").Ok = False,
             "group key capacity");
      GT := Groups.Empty_Table;
      Check (Groups.Find (GT, K1) = 0, "group absent");
      Groups.Find_Or_Create (GT, K1, Slot, Ok);
      Check (Ok and then Slot = 1, "group create first");
      Check (Groups.Find (GT, K1) = 1, "group find first");
      Groups.Find_Or_Create (GT, K2, Slot, Ok);
      Check (Ok and then Slot = 2, "group create second");
      Groups.Find_Or_Create (GT, K1, Slot, Ok);
      Check (Ok and then Slot = 1 and then GT.Count = 2,
             "group reuse");
      Groups.Find_Or_Create (GT, K3, Slot, Ok);
      Check (not Ok and then Slot = 0 and then GT.Count = 2,
             "group full");

      Groups.Clear (GT);
      Check (GT.Count = 0 and then Groups.Find (GT, K1) = 0,
             "group clear");
   end;
   Ada.Text_IO.Put_Line ("group keys: find/create checks passed");

   declare
      MW : Metrics.Window := Metrics.Empty_Window;
      R  : Metrics.Number_Result;
      F  : Metrics.Float_Result;
   begin
      Metrics.Observe (MW, 10, 10);
      Metrics.Observe (MW, 20, 20);
      Metrics.Observe (MW, 30, 40);
      Check (Metrics.Count_In_Window (MW, 30, 20) = 2,
             "metric count window");
      R := Metrics.Sum_In_Window (MW, 30, 20);
      Check (R.Ok and then R.Value = 60, "metric sum");
      F := Metrics.Average_In_Window (MW, 30, 20);
      Check (F.Ok and then F.Value = 30.0, "metric average");
      R := Metrics.Percentile_In_Window (MW, 30, 20, 50);
      Check (R.Ok and then R.Value = 20, "metric median");
      R := Metrics.Percentile_In_Window (MW, 30, 20, 100);
      Check (R.Ok and then R.Value = 40, "metric max");
      Check (Metrics.Holds (Cmp_GTE, 30.0, 30.0), "metric float holds");
   end;
   Ada.Text_IO.Put_Line ("metric window: sum/average/percentile passed");

   Load_Corr ("tests/corpus/corr_event_count.yml");
   Check (CSpec.Typ = Sigma_Verdict.Correlation_Spec.Event_Count,
          "event_count type");
   Check (CSpec.Rule_Count = 2 and then CSpec.Groups_Count = 1,
          "event_count lists");
   Check (CSpec.Timespan = 300, "event_count timespan");
   Check (CSpec.Cmp = Cmp_GTE and then CSpec.Threshold = 100,
          "event_count condition");

   Load_Corr ("tests/corpus/corr_neq.yml");
   Check (CSpec.Cmp = Cmp_NEQ and then CSpec.Threshold = 5,
          "event_count neq condition");

   Load_Corr ("tests/corpus/corr_value_count.yml");
   Check (CSpec.Typ = Sigma_Verdict.Correlation_Spec.Value_Count,
          "value_count type");
   Check (CSpec.Rule_Count = 1 and then CSpec.Groups_Count = 2,
          "value_count lists");
   Check (CSpec.Timespan = 86_400, "value_count timespan");
   Check (CSpec.Cmp = Cmp_GT and then CSpec.Threshold = 10,
          "value_count condition");
   Check (Sigma_Verdict.Correlation_Spec.Same
            (CSpec.Field, Sigma_Verdict.Correlation_Spec.To_Text
              ("User").Value),
          "value_count field");

   Load_Corr ("tests/corpus/corr_temporal.yml");
   Check (CSpec.Typ = Sigma_Verdict.Correlation_Spec.Temporal,
          "temporal type");
   Check (CSpec.Rule_Count = 2 and then CSpec.Groups_Count = 1,
          "temporal lists");

   Load_Corr ("tests/corpus/corr_temporal_ordered.yml");
   Check (CSpec.Typ = Sigma_Verdict.Correlation_Spec.Temporal_Ordered,
          "temporal_ordered type");

   Load_Corr ("tests/corpus/corr_field_list.yml");
   Check (CSpec.Typ = Sigma_Verdict.Correlation_Spec.Value_Count
            and then CSpec.Field_Count = 2,
          "multi-field value_count");

   Load_Corr ("tests/corpus/corr_value_sum.yml");
   Check (CSpec.Typ = Sigma_Verdict.Correlation_Spec.Value_Sum
            and then CSpec.Field_Count = 1
            and then Sigma_Verdict.Correlation_Spec.Same
              (CSpec.Field, Sigma_Verdict.Correlation_Spec.To_Text
                ("BytesSent").Value),
          "value_sum spec");
   Load_Corr ("tests/corpus/corr_value_avg.yml");
   Check (CSpec.Typ = Sigma_Verdict.Correlation_Spec.Value_Avg,
          "value_avg spec");
   Load_Corr ("tests/corpus/corr_value_percentile.yml");
   Check (CSpec.Typ = Sigma_Verdict.Correlation_Spec.Value_Percentile
            and then CSpec.Percentile = 95,
          "value_percentile spec");

   Load_Corr ("tests/corpus/corr_aliases.yml");
   Check (CSpec.Aliases_Count = 1, "alias count");
   Check (Sigma_Verdict.Correlation_Spec.Same
            (Sigma_Verdict.Correlation_Spec.Field_For
               (CSpec,
                Sigma_Verdict.Correlation_Spec.To_Text ("ip").Value, 1),
             Sigma_Verdict.Correlation_Spec.To_Text ("src_ip").Value)
            and then Sigma_Verdict.Correlation_Spec.Same
              (Sigma_Verdict.Correlation_Spec.Field_For
                 (CSpec,
                  Sigma_Verdict.Correlation_Spec.To_Text ("ip").Value, 2),
               Sigma_Verdict.Correlation_Spec.To_Text ("dest_ip").Value),
          "alias field resolution");
   Check (Sigma_Verdict.Correlation_Spec.Has_Field
            (CSpec,
             Sigma_Verdict.Correlation_Spec.To_Text ("ResponseTime").Value)
            = False,
          "field lookup clears between loads");
   Load_Corr ("tests/corpus/corr_value_percentile.yml");
   Check (Sigma_Verdict.Correlation_Spec.Has_Field
            (CSpec,
             Sigma_Verdict.Correlation_Spec.To_Text ("ResponseTime").Value),
          "field lookup metric");

   Load_Corr ("tests/corpus/corr_alias_bad.yml",
              Load_Bad_Correlation);
   Load_Corr ("tests/corpus/corr_bad_type.yml",
              Load_Unsupported_Correlation);
   Load_Corr ("tests/corpus/corr_missing_group.yml",
              Load_Bad_Correlation);
   Load_Corr ("tests/corpus/corr_missing_timespan.yml",
              Load_Bad_Correlation);
   Load_Corr ("tests/corpus/corr_bad_condition.yml",
              Load_Bad_Correlation);
   Load_Corr ("tests/corpus/corr_unknown_key.yml",
              Load_Bad_Correlation);
   Load_Corr ("tests/corpus/corr_bad_container.yml",
              Load_Bad_Correlation);
   Load_Corr ("tests/corpus/corr_no_correlation.yml",
              Load_Empty_Correlation);
   Ada.Text_IO.Put_Line ("correlation loader: spec/reject checks passed");

   declare
      Cat : Sigma_Verdict.Correlation_Spec.Catalog;
      Res : Sigma_Verdict.Correlation_Spec.Resolution;
   begin
      Load_Corr ("tests/corpus/corr_event_count.yml");
      Cat (1) := Sigma_Verdict.Correlation_Spec.To_Text ("rule_a").Value;
      Cat (2) := Sigma_Verdict.Correlation_Spec.To_Text ("rule_b").Value;
      Res := Sigma_Verdict.Correlation_Spec.Resolve (CSpec, 2, Cat);
      Check (Res.Ok and then Res.Refs (1) = 1 and then Res.Refs (2) = 2,
             "resolve both refs");
      Res := Sigma_Verdict.Correlation_Spec.Resolve (CSpec, 1, Cat);
      Check (not Res.Ok and then Res.Missing = 2,
             "resolve missing ref");
   end;
   Ada.Text_IO.Put_Line ("rule refs: resolve checks passed");
end Correlation_Smoke;
