with Ada.Text_IO;
with Sigma_Verdict.Boundary;
with Sigma_Verdict.Defaults;

--  P6 loader validation: schema, metadata shape, condition resolution,
--  chain legality. Every rejection is fail-closed and carries a
--  byte-offset Detail when the failing token is known.
procedure Validation_Smoke is

   use Sigma_Verdict.Defaults.Engine;
   use Sigma_Verdict.Boundary;

   Rule   : E.Compiled_Rule;
   Error  : Load_Error;
   Detail : Natural;

   procedure Check (Cond : Boolean; Name : String) is
   begin
      if not Cond then
         raise Program_Error with "FAILED: " & Name;
      end if;
   end Check;

   procedure Load_Text
     (Source : String; Name : String; Want : Load_Error;
      Want_Detail : Boolean := False)
   is
   begin
      Load_Detection (Source, Rule, Error, Detail);
      if Error /= Want then
         Ada.Text_IO.Put_Line
           ("UNEXPECTED LOAD: " & Load_Error'Image (Error) &
            " at" & Natural'Image (Detail));
         raise Program_Error with "validation load failed: " & Name;
      end if;
      if Want_Detail then
         Check (Detail > 0, "detail offset for " & Name);
      end if;
   end Load_Text;

   procedure Load_File
     (Path : String; Want : Load_Error; Want_Detail : Boolean := False)
   is
      F    : Ada.Text_IO.File_Type;
      Text : String (1 .. 4096);
      Last : Natural := 0;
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
      Load_Text (Text (1 .. Last), Path, Want, Want_Detail);
   end Load_File;

begin
   --  Metadata shapes: a fully valid header still loads and runs.
   Load_File ("tests/corpus/schema_valid.yml", Load_Ok);
   Check (Rule.Sel_Count = 1, "valid metadata selection count");
   Ada.Text_IO.Put_Line ("validated: title/id/status/license/logsource");

   --  Required top-level fields.
   Load_File ("tests/corpus/schema_missing_title.yml", Load_Missing_Field);
   Load_File ("tests/corpus/schema_missing_logsource.yml",
              Load_Missing_Field);
   Load_File ("tests/corpus/schema_missing_detection.yml",
              Load_Missing_Field);
   Ada.Text_IO.Put_Line ("rejected: missing title/logsource/detection");

   --  Metadata values with a known failure token carry an offset.
   Load_File ("tests/corpus/schema_empty_title.yml",
              Load_Bad_Metadata, True);
   Load_File ("tests/corpus/schema_bad_id.yml",
              Load_Bad_Metadata, True);
   Load_File ("tests/corpus/schema_bad_status.yml",
              Load_Bad_Metadata, True);
   Load_File ("tests/corpus/schema_empty_license.yml",
              Load_Bad_Metadata, True);
   Load_Text
     ("title: First title" & ASCII.LF &
      "title: Second title" & ASCII.LF &
      "logsource:" & ASCII.LF &
      "  product: windows" & ASCII.LF &
      "detection:" & ASCII.LF &
      "  selection:" & ASCII.LF &
      "    EventID: 4728" & ASCII.LF &
      "  condition: selection" & ASCII.LF,
      "inline duplicate title", Load_Bad_Metadata, True);
   Ada.Text_IO.Put_Line ("rejected: bad/duplicate title/id/status/license");

   --  logsource must be a non-empty mapping with a classifier and
   --  only Sigma's category/product/service/definition keys.
   Load_File ("tests/corpus/schema_empty_logsource.yml",
              Load_Bad_Metadata);
   Load_File ("tests/corpus/schema_bad_logsource_scalar.yml",
              Load_Bad_Metadata, True);
   Load_File ("tests/corpus/schema_unknown_logsource_key.yml",
              Load_Bad_Metadata, True);
   Ada.Text_IO.Put_Line ("rejected: malformed logsource");

   --  detection shape: a missing condition is still an empty rule;
   --  duplicate condition keys, scalar detection, and mapping
   --  conditions are schema errors.
   Load_File ("tests/corpus/schema_missing_condition.yml",
              Load_Empty_Rule);
   Load_Text
     ("title: Duplicate condition" & ASCII.LF &
      "logsource:" & ASCII.LF &
      "  product: windows" & ASCII.LF &
      "detection:" & ASCII.LF &
      "  selection:" & ASCII.LF &
      "    EventID: 4728" & ASCII.LF &
      "  condition: selection" & ASCII.LF &
      "  condition: selection" & ASCII.LF,
      "inline duplicate condition", Load_Bad_Metadata, True);
   Load_File ("tests/corpus/schema_detection_scalar.yml",
              Load_Bad_Metadata, True);
   Load_File ("tests/corpus/schema_condition_mapping.yml",
              Load_Bad_Metadata, True);
   Load_File ("tests/corpus/schema_root_condition.yml",
              Load_Bad_Metadata, True);
   Ada.Text_IO.Put_Line ("rejected: malformed detection/condition");

   --  Condition references must resolve: exact names, prefixes and
   --  duplicate selection names are rejected at load.
   Load_File ("tests/corpus/schema_unresolved_ref.yml",
              Load_Unresolved_Condition, True);
   Load_File ("tests/corpus/schema_unresolved_prefix.yml",
              Load_Unresolved_Condition, True);
   Load_Text
     ("title: Duplicate selection" & ASCII.LF &
      "logsource:" & ASCII.LF &
      "  product: windows" & ASCII.LF &
      "detection:" & ASCII.LF &
      "  selection:" & ASCII.LF &
      "    EventID: 4728" & ASCII.LF &
      "  selection:" & ASCII.LF &
      "    EventID: 4729" & ASCII.LF &
      "  condition: selection" & ASCII.LF,
      "inline duplicate selection", Load_Duplicate_Selection, True);
   Ada.Text_IO.Put_Line ("rejected: unresolved/duplicate references");

   --  Chain legality: two matchers are refused at load, and a view
   --  (windash) over an integer is a string-only type error.
   Load_File ("tests/corpus/schema_two_matchers.yml",
              Load_Unsupported_Chain, True);
   Load_File ("tests/corpus/schema_two_views.yml",
              Load_Unsupported_Chain, True);
   Load_File ("tests/corpus/schema_cased_re_i.yml",
              Load_Unsupported_Chain, True);
   Load_File ("tests/corpus/schema_windash_int.yml",
              Load_Bad_Value, True);
   Ada.Text_IO.Put_Line ("rejected: illegal chains / non-text windash");

   Ada.Text_IO.Put_Line ("validation_smoke: all checks passed");
end Validation_Smoke;
