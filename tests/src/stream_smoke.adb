with Ada.Text_IO;
with Sigma_Verdict.Boundary;
with Sigma_Verdict.Correlation_Spec;
with Sigma_Verdict.Defaults;
with Stream_Capture;

--  P7 multi-document stream loader: detection + correlation callbacks.
procedure Stream_Smoke is

   use Sigma_Verdict.Boundary;
   use Sigma_Verdict.Defaults.Engine;

   procedure Check (Cond : Boolean; Name : String) is
   begin
      if not Cond then
         raise Program_Error with "FAILED: " & Name;
      end if;
   end Check;

   procedure Load_Text
     (Text : String; Want_Docs : Natural; Want : Load_Error := Load_Ok)
   is
      Count  : Natural;
      Error  : Load_Error;
      Detail : Natural;
   begin
      Stream_Capture.Det_Count := 0;
      Stream_Capture.Corr_Count := 0;
      Load_Stream (Text, Stream_Capture.On_Det'Access, Stream_Capture.On_Corr'Access,
                   Count, Error, Detail);
      if Error /= Want then
         Ada.Text_IO.Put_Line
           ("UNEXPECTED STREAM: " & Load_Error'Image (Error) &
            " at" & Natural'Image (Detail));
         raise Program_Error with "stream load failed";
      end if;
      Check (Count = Want_Docs, "stream document count");
   end Load_Text;

   F      : Ada.Text_IO.File_Type;
   Text   : String (1 .. 8192);
   Last   : Natural := 0;
   Count  : Natural;
   Error  : Load_Error;
   Detail : Natural;

begin
   Ada.Text_IO.Open (F, Ada.Text_IO.In_File,
                     "tests/corpus/stream_detections.yml");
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

   Load_Stream (Text (1 .. Last), Stream_Capture.On_Det'Access, Stream_Capture.On_Corr'Access,
                Count, Error, Detail);
   Check (Error = Load_Ok and then Count = 2
            and then Stream_Capture.Det_Count = 2 and then Stream_Capture.Corr_Count = 0,
          "detection stream");

   Stream_Capture.Det_Count := 0;
   Stream_Capture.Corr_Count := 0;
   Ada.Text_IO.Open (F, Ada.Text_IO.In_File,
                     "tests/corpus/stream_mixed.yml");
   Last := 0;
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

   Load_Stream (Text (1 .. Last), Stream_Capture.On_Det'Access, Stream_Capture.On_Corr'Access,
                Count, Error, Detail);
   Check (Error = Load_Ok and then Count = 2
            and then Stream_Capture.Det_Count = 1 and then Stream_Capture.Corr_Count = 1,
          "mixed stream");

   Stream_Capture.Det_Count := 0;
   Stream_Capture.Corr_Count := 0;
   Ada.Text_IO.Open (F, Ada.Text_IO.In_File,
                     "tests/corpus/stream_bad.yml");
   Last := 0;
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

   Load_Stream (Text (1 .. Last), Stream_Capture.On_Det'Access, Stream_Capture.On_Corr'Access,
                Count, Error, Detail);
   Check (Error = Load_Missing_Field and then Count = 1
            and then Stream_Capture.Det_Count = 1,
          "bad stream");

   Load_Text ("   " & ASCII.LF, 0, Load_Empty_Rule);
   Ada.Text_IO.Put_Line ("stream_smoke: all checks passed");
end Stream_Smoke;
