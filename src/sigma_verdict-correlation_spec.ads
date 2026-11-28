--  Copyright 2026 Ryan
--  SPDX-License-Identifier: Apache-2.0
--
--  P5 correlation-rule specification and rule-reference resolution.
--
--  The boundary parses a `correlation:` document into Spec; the
--  caller owns the catalog of rule names/ids and resolves references
--  to catalog indices before feeding events to the windows.

with Sigma_Verdict.Limits;
with Sigma_Verdict.Threshold;

package Sigma_Verdict.Correlation_Spec with SPARK_Mode is

   type Kind is
     (Event_Count, Value_Count, Temporal, Temporal_Ordered,
      Value_Sum, Value_Avg, Value_Percentile);

   subtype Compare is Threshold.Kind;

   Max_Rule_Refs : constant := Limits.Default_Correlation_Rules;
   Max_Groups    : constant := Limits.Default_Correlation_Group_Fields;
   Max_Text      : constant := Limits.Default_Correlation_Value_Length;
   Max_Catalog   : constant := Limits.Default_Correlation_Catalog;
   Max_Aliases   : constant := Limits.Default_Correlation_Aliases;

   type Text is record
      Length : Natural := 0;
      Data   : String (1 .. Max_Text) := [others => ' '];
   end record
     with Dynamic_Predicate => Text.Length <= Max_Text;

   type Text_Result is record
      Ok    : Boolean := False;
      Value : Text;
   end record;

   function To_Text (S : String) return Text_Result
     with Post => (if To_Text'Result.Ok
                   then To_Text'Result.Value.Length = S'Length
                   else True);
   function Same (A, B : Text) return Boolean;

   subtype Rule_Ref_Count is Natural range 0 .. Max_Rule_Refs;
   type Rule_Ref_Array is array (1 .. Max_Rule_Refs) of Text;

   subtype Group_Count is Natural range 0 .. Max_Groups;
   type Group_Array is array (1 .. Max_Groups) of Text;

   subtype Alias_Count is Natural range 0 .. Max_Aliases;
   type Rule_Presence is array (1 .. Max_Rule_Refs) of Boolean;
   type Alias_Field_Array is array (1 .. Max_Rule_Refs) of Text;

   type Alias_Entry is record
      Name          : Text;
      Sources       : Alias_Field_Array := [others => <>];
      Fields        : Alias_Field_Array := [others => <>];
      Has           : Rule_Presence := [others => False];
      Mapping_Count : Natural := 0;
   end record;

   type Alias_Array is array (1 .. Max_Aliases) of Alias_Entry;

   type Spec is record
      Typ         : Kind := Event_Count;
      Rules       : Rule_Ref_Array := [others => <>];
      Rule_Count  : Rule_Ref_Count := 0;
      Groups      : Group_Array := [others => <>];
      Groups_Count : Group_Count := 0;
      Fields      : Group_Array := [others => <>];
      Field_Count : Group_Count := 0;
      Aliases     : Alias_Array := [others => <>];
      Aliases_Count : Alias_Count := 0;
      Timespan    : Natural := 0;
      Cmp         : Compare := Threshold.Cmp_GT;
      Threshold   : Natural := 0;
      Percentile  : Natural := 50;
      Field       : Text := (Length => 0, Data => [others => ' ']);
   end record;

   Empty_Spec : constant Spec :=
     (Typ         => Event_Count,
      Rules       => [others => <>],
      Rule_Count  => 0,
      Groups      => [others => <>],
      Groups_Count => 0,
      Fields      => [others => <>],
      Field_Count => 0,
      Aliases     => [others => <>],
      Aliases_Count => 0,
      Timespan    => 0,
      Cmp         => Threshold.Cmp_GT,
      Threshold   => 0,
      Percentile  => 50,
      Field       => <>);

   subtype Catalog_Count is Natural range 0 .. Max_Catalog;
   type Catalog is array (1 .. Max_Catalog) of Text;

   type Resolved_Array is array (1 .. Max_Rule_Refs) of Natural;

   type Resolution is record
      Refs    : Resolved_Array := [others => 0];
      Ok      : Boolean := True;
      Missing : Natural := 0;
   end record;
   --  Refs(1 .. Rule_Count) hold catalog indices; Missing is the
   --  1-based rule-reference position that failed, or 0.

   function Resolve
     (S : Spec; Count : Catalog_Count; Cat : Catalog) return Resolution;
   --  First catalog entry with the same text wins. Duplicate rule
   --  references remain distinct positions (needed by
   --  temporal_ordered).

   function Field_For
     (S : Spec; Group : Text; Rule_Index : Positive) return Text;
   --  Resolve one group-by entry for one rule position. If Group names
   --  an alias and Rule_Index has a mapping, the mapped field is
   --  returned; otherwise Group is returned unchanged.

   function Has_Field
     (S : Spec; Field : Text) return Boolean;
   --  True when Field is one of the parsed condition.field values.

end Sigma_Verdict.Correlation_Spec;
