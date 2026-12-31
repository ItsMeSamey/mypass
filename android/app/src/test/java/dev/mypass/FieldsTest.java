package dev.mypass;
import org.junit.Test;
import org.junit.runner.RunWith;
import static org.junit.Assert.*;
import org.robolectric.*;
import org.robolectric.annotation.Config;
import android.view.*;
import android.widget.*;
import android.os.Looper;
import java.util.*;
import org.json.JSONObject;
import smallthingz.ui.text.view.ParagraphView;
import java.time.Duration;
import smallthingz.ui.components.NativeStandardIconButtonView;
import smallthingz.ui.components.NativeTextField;
import smallthingz.ui.components.NativeMaterialButtonView;
import smallthingz.ui.components.NativeSegmentedChoice;

@RunWith(RobolectricTestRunner.class)
@Config(sdk=35)
public class FieldsTest {
    @Test public void generatorStopsUpdatingDetachedLengthLabel() throws Exception {
        try (var ctrl = Robolectric.buildActivity(MainActivity.class).setup()) {
            var activity = ctrl.get();
            var generator = MainActivity.class.getDeclaredMethod("generator");
            generator.setAccessible(true);
            generator.invoke(activity);
            var root = activity.getWindow().getDecorView();
            var sliders = new ArrayList<SeekBar>();
            collect(root, SeekBar.class, sliders);
            assertEquals(1, sliders.size());
            var slider = sliders.get(0);
            var labels = new ArrayList<ParagraphView>();
            collect(root, ParagraphView.class, labels);
            var label = labels.stream().filter(v -> "24 characters".contentEquals(v.getText())).findFirst().orElseThrow();
            slider.setProgress(28);
            assertEquals("28 characters", label.getText().toString());
            generator.invoke(activity);
            slider.setProgress(32);
            assertEquals("28 characters", label.getText().toString());
        }
    }

    @Test public void unlockHomeRendersEveryCategoryIcon() throws Exception {
        try (var ctrl = Robolectric.buildActivity(MainActivity.class).setup()) {
            var activity = ctrl.get();
            var home = MainActivity.class.getDeclaredMethod("localCategories", String.class, String.class);
            home.setAccessible(true);
            home.invoke(activity, "", "");
            var page = MainActivity.class.getDeclaredField("page");
            page.setAccessible(true);
            var container = (LinearLayout)page.get(activity);
            ListView list = null;
            for (int i = 0; i < container.getChildCount(); i++)
                if (container.getChildAt(i) instanceof ListView) list = (ListView)container.getChildAt(i);
            assertNotNull(list);
            var adapter = list.getAdapter();
            assertEquals(12, adapter.getCount());
            for (int i = 0; i < adapter.getCount(); i++) {
                var row = (LinearLayout)adapter.getView(i, null, list);
                assertNotNull(((ImageView)row.getChildAt(0)).getDrawable());
            }
        }
    }

    @Test public void homeSearchIsCollapsedUntilRequested() throws Exception {
        try (var ctrl = Robolectric.buildActivity(MainActivity.class).setup()) {
            ctrl.windowFocusChanged(true);
            var activity = ctrl.get();
            var home = MainActivity.class.getDeclaredMethod("localCategories", String.class, String.class);
            home.setAccessible(true);
            var rows = MainActivity.class.getDeclaredField("currentRows");
            rows.setAccessible(true);
            rows.set(activity, List.of(new LoginRow("01","Mail","https://mail.example.org","alice",false,false)));
            home.invoke(activity, "", "");
            var busy = MainActivity.class.getDeclaredField("busy");
            busy.setAccessible(true);
            busy.setBoolean(activity, false);
            var root = activity.getWindow().getDecorView();
            scan(root);
            var field = fields.get(0);
            var row = (View) field.getParent();
            var titles = new ArrayList<ImageView>();
            collect(root, ImageView.class, titles);
            var title = titles.stream().filter(v -> "MyPass".equals(v.getContentDescription())).findFirst().orElseThrow();
            assertSame(title.getParent(), row.getParent());
            assertEquals(View.VISIBLE, title.getVisibility());
            assertEquals(View.GONE, row.getVisibility());
            var tools = new ArrayList<NativeMaterialButtonView>();
            collect(root, NativeMaterialButtonView.class, tools);
            var find = tools.stream()
                .filter(v -> "Search vault".equals(v.getTooltipText())).findFirst().orElseThrow();
            find.performClick();
            assertEquals(View.GONE, title.getVisibility());
            assertEquals(View.VISIBLE, row.getVisibility());
            var lists = new ArrayList<ListView>();
            collect(root, ListView.class, lists);
            var results = lists.get(0).getAdapter();
            field.setText("ALICE");
            assertEquals(1, results.getCount());
            field.setText("example.org");
            assertEquals(1, results.getCount());
            field.setText("absent");
            assertEquals(0, results.getCount());
            eyes.stream().filter(v -> "Close search".equals(v.getTooltipText())).findFirst().orElseThrow().performClick();
            assertEquals(View.GONE, row.getVisibility());
            assertEquals(View.VISIBLE, title.getVisibility());
            assertEquals("", field.getText().toString());
            assertEquals(12, results.getCount());
        }
    }

    @Test public void importedLoginShowsOrdinaryValuesAndHonorsReprompt() throws Exception {
        try (var ctrl = Robolectric.buildActivity(MainActivity.class).setup()) {
            var activity = ctrl.get();
            var screen = MainActivity.class.getDeclaredMethod("screen", boolean.class, boolean.class, kotlin.jvm.functions.Function0.class);
            screen.setAccessible(true);
            var render = MainActivity.class.getDeclaredMethod("importedFields", Object.class, String.class, JSONObject.class);
            render.setAccessible(true);
            var preview = new JSONObject("""
                {"folder":"Personal","passkeys":[{"rp_id":"example.org","username":"passkey-user","display_name":"Display Name"}],"totp":true,"fields":[
                  {"kind":1,"label":"Notes","value":"ordinary note","concealed":false},
                  {"kind":2,"label":"Username","value":"alice","concealed":false},
                  {"kind":3,"label":"Password","value":"never show","concealed":true},
                  {"kind":4,"label":"Website","value":"https://example.org","concealed":false},
                  {"kind":5,"label":"Hidden","value":"hidden value","concealed":true}]}
                """);
            for (boolean protectedItem : new boolean[]{false, true}) {
                screen.invoke(activity, false, false, null);
                render.invoke(activity, new Object(), "01", preview.put("reprompt", protectedItem));
                var root = activity.getWindow().getDecorView();
                var paragraphs = new ArrayList<ParagraphView>();
                collect(root, ParagraphView.class, paragraphs);
                var values = paragraphs.stream().map(ParagraphView::getText).toList();
                assertFalse(values.contains("never show"));
                assertFalse(values.contains("hidden value"));
                assertTrue(values.contains("Personal"));
                for (var value : List.of("alice", "ordinary note", "https://example.org", "passkey-user", "Display Name"))
                    assertEquals(!protectedItem, values.contains(value));
                assertTrue(values.indexOf("Login details") < values.indexOf("Passkeys"));
                assertTrue(values.indexOf("Passkeys") < values.indexOf("Verification code"));
                assertTrue(values.indexOf("Verification code") < values.indexOf("Website"));
                eyes.clear();
                scan(root);
                var actions = eyes.stream().map(View::getContentDescription).toList();
                assertTrue(actions.contains("Copy Username"));
                assertTrue(actions.contains("Show password"));
                assertTrue(actions.contains("Show Hidden"));
                assertEquals(protectedItem, actions.contains("Show Username"));
                assertEquals(protectedItem, actions.contains("Show Notes"));
            }
        }
    }

    List<EditText> fields = new ArrayList<>();
    List<View> eyes = new ArrayList<>();
    private void scan(View v) {
        if(v instanceof NativeTextField) fields.add((EditText)v);
        if(v instanceof NativeStandardIconButtonView) eyes.add(((NativeStandardIconButtonView)v).getVisual());
        if(v instanceof ViewGroup) {
            ViewGroup g=(ViewGroup)v;
            for(int i=0;i<g.getChildCount();++i) scan(g.getChildAt(i));
        }
    }
    private <T extends View> void collect(View v, Class<T> kind, List<T> result) {
        if (kind.isInstance(v)) result.add(kind.cast(v));
        if (v instanceof ViewGroup) {
            var group=(ViewGroup)v;
            for (int i=0;i<group.getChildCount();++i) collect(group.getChildAt(i),kind,result);
        }
    }
    @Test public void creationEyes() throws Exception {
        try(var ctrl=Robolectric.buildActivity(MainActivity.class).setup()) {
            ctrl.windowFocusChanged(true);
            var clock=Shadows.shadowOf(Looper.getMainLooper());
            var a=ctrl.get();
            for(int i=0;i<100&&eyes.isEmpty();i++){
                Thread.sleep(10);clock.idle();scan(a.getWindow().getDecorView());
            }
            assertEquals(2,fields.size());assertEquals(2,eyes.size());
            for(int i=0;i<2;i++){
                var field=fields.get(i);
                field.requestFocus();
                field.setText("synthetic");
                field.setSelection(4);
                assertNotNull(field.getTransformationMethod());
                eyes.get(i).performClick(); assertNull(field.getTransformationMethod());
                assertEquals(4,field.getSelectionEnd());
                clock.idleFor(Duration.ofSeconds(10));
                assertNotNull(field.getTransformationMethod());
                eyes.get(i).performClick();assertNull(field.getTransformationMethod());
                fields.get(1-i).requestFocus();
                assertNotNull(field.getTransformationMethod());
            }
        }
    }
    @Test public void expiryAndPrivacy() throws Exception {
        try(var ctrl=Robolectric.buildActivity(MainActivity.class).setup()) {
            ctrl.windowFocusChanged(true);
            var clock=Shadows.shadowOf(Looper.getMainLooper());
            var a=ctrl.get();
            for(int i=0;i<100&&eyes.isEmpty();i++){
                Thread.sleep(10);clock.idle();scan(a.getWindow().getDecorView());
            }
            assertEquals(2,fields.size());
            var icon=(android.graphics.drawable.AdaptiveIconDrawable)a.getApplicationInfo().loadIcon(a.getPackageManager());
            assertNull(icon.getMonochrome());
            assertNotNull(icon.getForeground());
            var info=a.getPackageManager().getActivityInfo(a.getComponentName(),0);
            assertEquals(0,info.flags & (android.content.pm.ActivityInfo.FLAG_EXCLUDE_FROM_RECENTS |
                android.content.pm.ActivityInfo.FLAG_NO_HISTORY | android.content.pm.ActivityInfo.FLAG_AUTO_REMOVE_FROM_RECENTS));
            var color = new android.util.TypedValue();
            assertTrue(a.getTheme().resolveAttribute(android.R.attr.colorAccent, color, true));
            assertEquals(a.getColor(android.R.color.system_primary_light),color.data);
            var state=MainActivity.class.getDeclaredField("unlocked");
            var expires=MainActivity.class.getDeclaredField("expires");
            var frame=MainActivity.class.getDeclaredField("root");
            for(var field:List.of(state,expires,frame))field.setAccessible(true);
            var root=(View)frame.get(a);
            state.setBoolean(a,true);
            expires.setLong(a,android.os.SystemClock.elapsedRealtime()+1000);
            a.onUserInteraction();
            assertEquals(3600000L,expires.getLong(a)-android.os.SystemClock.elapsedRealtime());
            fields.get(0).requestFocus();
            eyes.get(0).performClick();
            assertNull(fields.get(0).getTransformationMethod());
            ctrl.pause();
            assertEquals(View.INVISIBLE,root.getVisibility());
            assertNotNull(fields.get(0).getTransformationMethod());
            expires.setLong(a,android.os.SystemClock.elapsedRealtime()+1000);
            ctrl.resume();
            assertTrue(state.getBoolean(a));
            assertEquals(View.VISIBLE,root.getVisibility());
            assertEquals(3600000L,expires.getLong(a)-android.os.SystemClock.elapsedRealtime());
            ctrl.pause();
            expires.setLong(a,android.os.SystemClock.elapsedRealtime());
            ctrl.resume();
            assertFalse(state.getBoolean(a));
        }
    }
    @Test public void unclassifiedBiometricFailurePreservesEnrollment() throws Exception {
        try(var ctrl=Robolectric.buildActivity(MainActivity.class).setup()) {
            var a=ctrl.get();
            var unlock=new BiometricUnlock(a);
            assertFalse(unlock.getEnabled());
            a.getSharedPreferences("biometric",0).edit().putString("personal.unlock","A===").commit();
            assertTrue(unlock.getEnabled());
            var done = new java.util.concurrent.atomic.AtomicBoolean();
            unlock.authenticate(() -> true,secret -> {
                assertNull(secret);
                done.set(true);
                return kotlin.Unit.INSTANCE;
            });
            assertTrue(done.get());
            assertTrue(unlock.getFailed());
            assertTrue(unlock.getEnabled());
            assertEquals("A===",a.getSharedPreferences("biometric",0).getString("personal.unlock",null));
        }
    }
    private int switches(View view) {
        if (view instanceof smallthingz.ui.components.NativeToggleRow) return 1;
        int count = 0;
        if (view instanceof ViewGroup group)
            for (int i=0; i<group.getChildCount(); i++) count += switches(group.getChildAt(i));
        return count;
    }

    private void capture(MainActivity a,String name)throws Exception{
        var field=MainActivity.class.getDeclaredField("root");
        field.setAccessible(true);
        var root=(View)field.get(a);
        root.measure(View.MeasureSpec.makeMeasureSpec(390,View.MeasureSpec.EXACTLY),
            View.MeasureSpec.makeMeasureSpec(720,View.MeasureSpec.EXACTLY));
        root.layout(0,0,390,720);
        var b=android.graphics.Bitmap.createBitmap(390,720,android.graphics.Bitmap.Config.ARGB_8888);
        root.draw(new android.graphics.Canvas(b));
        String dir = System.getenv("MYPASS_RENDER_DIR");
        if (dir == null) return;
        try(var f=new java.io.FileOutputStream(new java.io.File(dir, "mypass-"+name+".png"))){
            b.compress(android.graphics.Bitmap.CompressFormat.PNG,100,f);
        }
    }
    @Test @Config(qualifiers="w390dp-h720dp-mdpi")
    @org.robolectric.annotation.GraphicsMode(org.robolectric.annotation.GraphicsMode.Mode.NATIVE)
    public void vaultViews()throws Exception{
        try(var ctrl=Robolectric.buildActivity(MainActivity.class).setup()) {
            ctrl.windowFocusChanged(true);
            var clock=Shadows.shadowOf(Looper.getMainLooper());
            var a=ctrl.get();
            for(int i=0;i<100&&eyes.isEmpty();i++){
                Thread.sleep(10);clock.idle();scan(a.getWindow().getDecorView());
            }
            capture(a,"create");
            var decor = a.getWindow().getDecorView();
            assertEquals(0, switches(decor));
            var gate=MainActivity.class.getDeclaredMethod("gate",boolean.class,String.class);
            gate.setAccessible(true);
            gate.invoke(a,false,"");
            capture(a,"locked");
            assertEquals(0, switches(decor));
            var prefs=a.getSharedPreferences("biometric",0);
            prefs.edit().putString("personal.unlock","A===").commit();
            var offer=MainActivity.class.getDeclaredField("offerBiometric");
            offer.setAccessible(true);
            offer.setBoolean(a,false);
            gate.invoke(a,false,"");
            fields.clear();
            eyes.clear();
            scan(decor);
            assertEquals(1,fields.size());
            assertEquals(2,eyes.size());
            assertEquals("Use biometrics", eyes.get(1).getContentDescription());
            assertEquals(0, switches(decor));
            capture(a,"biometric");
            eyes.get(1).performClick();
            assertEquals("A===",prefs.getString("personal.unlock",null));
            assertEquals(0, switches(decor));
            var settings=MainActivity.class.getDeclaredMethod("settings",kotlin.jvm.functions.Function0.class);
            settings.setAccessible(true);
            kotlin.jvm.functions.Function0<kotlin.Unit> back=()->kotlin.Unit.INSTANCE;
            settings.invoke(a,back);
            assertEquals(0,switches(decor));
            var unlocked=MainActivity.class.getDeclaredField("unlocked");
            unlocked.setAccessible(true);
            unlocked.setBoolean(a,true);
            settings.invoke(a,back);
            for(int i=0;i<100&&switches(decor)<5;i++){Thread.sleep(10);clock.idle();}
            assertEquals(5,switches(decor));
            capture(a,"settings");
            var categories=MainActivity.class.getDeclaredMethod("localCategories",String.class,String.class);
            categories.setAccessible(true);
            categories.invoke(a,"","");
            capture(a,"home");
            var homeActions=new ArrayList<NativeMaterialButtonView>();
            collect(decor,NativeMaterialButtonView.class,homeActions);
            assertEquals(1,homeActions.stream().filter(v->"Lock".equals(v.getContentDescription())).count());
            assertTrue(homeActions.stream().anyMatch(v->"New item".equals(v.getContentDescription())));
            assertFalse(homeActions.stream().anyMatch(v->"Group by".equals(v.getContentDescription())));
            var mark = a.getDrawable(R.drawable.mypass_mark);
            var bitmap = android.graphics.Bitmap.createBitmap(108,108,android.graphics.Bitmap.Config.ARGB_8888);
            mark.setBounds(0,0,108,108);
            mark.draw(new android.graphics.Canvas(bitmap));
            assertEquals(a.getColor(android.R.color.system_accent1_300), bitmap.getPixel(32,52));
            assertEquals(a.getColor(android.R.color.system_neutral1_50), bitmap.getPixel(48,52));
            assertNotEquals(bitmap.getPixel(32,52),bitmap.getPixel(48,52));
            var add = MainActivity.class.getDeclaredMethod("newBarcode", NoteRow.class, String.class, String.class);
            add.setAccessible(true);
            add.invoke(a, null, "", "");
            capture(a,"barcode-add");
            add.invoke(a, new NoteRow("fixture","Barcode: Example market",false,false,false),
                "EAN_13\n4006381333931", "Example market");
            capture(a,"barcode-edit");
            var selectors = new ArrayList<NativeSegmentedChoice>();
            collect(decor,NativeSegmentedChoice.class,selectors);
            assertTrue(selectors.isEmpty());
            var editFields = new ArrayList<EditText>();
            collect(decor, EditText.class, editFields);
            assertEquals(2, editFields.size());
            assertEquals("4006381333931",editFields.get(1).getText().toString());
            var review = MainActivity.class.getDeclaredMethod("reviewBarcodes",List.class,Map.class,int.class);
            review.setAccessible(true);
            review.invoke(a,List.of("EAN_13\n4006381333931", "CODE_128\nTest 12"),Map.of(),2);
            var inputs = new ArrayList<EditText>();
            collect(decor, EditText.class, inputs);
            assertEquals(2, inputs.size());
            inputs.get(0).setText("Example market");
            for(int i=0;i<12;i++){Thread.sleep(15);clock.idle();}
            capture(a,"barcode-review");
            categories.invoke(a,"Logins","");
            capture(a,"login-folder");
            var rows=MainActivity.class.getDeclaredField("currentRows");
            rows.setAccessible(true);
            var login=new LoginRow("01","Mail","https://mail.example.org","alex@example.org",false,false);
            rows.set(a,List.of(login,
                new LoginRow("02","Calendar","https://example.org","alex@example.org",false,false),
                new LoginRow("03","Studio","https://example.net","work",false,false),
                new LoginRow("04","Library","https://library.example.org","",false,false)));
            categories.invoke(a,"Logins","");
            capture(a,"list");
            fields.clear(); eyes.clear(); scan(decor);
            var grouping=eyes.stream().filter(v->"Group by".equals(v.getTooltipText())).findFirst().orElseThrow();
            assertTrue(grouping.isShown());
            var lists=new ArrayList<ListView>();
            collect(decor,ListView.class,lists);
            var list=lists.get(0);
            assertEquals(4,list.getAdapter().getCount());
            var first=(ViewGroup)list.getAdapter().getView(0,null,list);
            assertTrue(first.getChildAt(0).performLongClick());
            assertFalse(grouping.isShown());
            capture(a,"selection");
            eyes.clear(); scan(decor);
            eyes.stream().filter(v->"Cancel selection".equals(v.getTooltipText())).findFirst().orElseThrow().performClick();
            assertTrue(grouping.isShown());
            var search=fields.get(0);
            eyes.stream().filter(v->"Search logins".equals(v.getTooltipText())).findFirst().orElseThrow().performClick();
            assertFalse(grouping.isShown());
            assertTrue(search.isShown());
            search.setText("mail");
            assertEquals(1,list.getAdapter().getCount());
            capture(a,"search");
            var detail=MainActivity.class.getDeclaredMethod("detail",LoginRow.class,kotlin.jvm.functions.Function0.class);
            detail.setAccessible(true);
            detail.invoke(a,login,(kotlin.jvm.functions.Function0<kotlin.Unit>)(()->kotlin.Unit.INSTANCE));
            capture(a,"detail");
            eyes.clear();
            scan(decor);
            var entryActions = eyes.stream().map(View::getContentDescription).toList();
            assertFalse(entryActions.contains("Lock"));
            assertTrue(entryActions.contains("Archive"));
            var archiveButton=eyes.stream().filter(v->"Archive".equals(v.getContentDescription())).findFirst().orElseThrow();
            var trashButton=eyes.stream().filter(v->"Move to Trash".equals(v.getContentDescription())).findFirst().orElseThrow();
            assertSame(((View)trashButton.getParent()).getParent(),((View)archiveButton.getParent()).getParent());
            var edit=MainActivity.class.getDeclaredMethod("edit",LoginRow.class,kotlin.jvm.functions.Function0.class);
            edit.setAccessible(true);
            edit.invoke(a,null,back);
            capture(a,"edit");
            edit.invoke(a,login,back);
            capture(a,"login-edit");
            var form=MainActivity.class.getDeclaredMethod("importedEditor",String.class,JSONObject.class,boolean.class,
                kotlin.jvm.functions.Function0.class,kotlin.jvm.functions.Function0.class,AuthenticatorTransfer.Account.class);
            form.setAccessible(true);
            var prepared=new JSONObject("""
                {"grant":"AAAAAAAAAAAAAAAAAAAAAA","editors":[
                {"selector":{"type":"title"},"view":{"label":"Title","present":true,"concealed":false,"value":"Mail"}},
                {"selector":{"type":"field","kind":2,"index":0},"view":{"label":"Username","present":true,"concealed":false,"value":"alex@example.org"}},
                {"selector":{"type":"field","kind":3,"index":0},"view":{"label":"Password","present":true,"concealed":true}},
                {"selector":{"type":"totp"},"view":{"label":"Authenticator setup key","present":false,"concealed":true}},
                {"selector":{"type":"website","index":0},"view":{"label":"Website","present":true,"concealed":false,"value":"https://mail.example.org","default_match":0}},
                {"selector":{"type":"website","index":1},"view":{"label":"Website","present":false,"concealed":false,"default_match":0}},
                {"selector":{"type":"field","kind":1,"index":0},"view":{"label":"Notes","present":true,"concealed":false,"value":"Example note"}},
                {"selector":{"type":"custom","index":0},"view":{"label":"Custom field","present":false,"concealed":false}},
                {"selector":{"type":"favorite"},"view":{"label":"Favorite","present":true,"concealed":false,"flag":true}}
                ]}
                """);
            form.invoke(a,"a".repeat(64),prepared,false,back,back,null);
            capture(a,"imported-edit");
            fields.clear();eyes.clear();scan(decor);
            var values=fields.stream().map(v->v.getText().toString()).toList();
            assertTrue(values.containsAll(List.of("Mail","alex@example.org","https://mail.example.org","Example note")));
            var editTools=eyes.stream().map(View::getContentDescription).toList();
            assertTrue(editTools.contains("Set up authenticator"));
            assertTrue(editTools.contains("Save"));
            assertFalse(editTools.contains("Undo last edit"));
            assertFalse(editTools.contains("Lock"));
            var itemEdit=MainActivity.class.getDeclaredMethod("editLocalItem",LocalKind.class,LocalRow.class,
                LocalEditFields.class,kotlin.jvm.functions.Function0.class);
            itemEdit.setAccessible(true);
            var holder="Avery".toCharArray();
            itemEdit.invoke(a,LocalKind.Card,new LocalRow("fixture",LocalKind.Card,"Travel",false,false),
                new LocalEditFields.Card(holder,4,2031,"4242",true),back);
            capture(a,"card-edit");
            fields.clear();eyes.clear();scan(decor);
            assertEquals(List.of("Travel","Avery","","4","2031",""),fields.stream().map(v->v.getText().toString()).toList());
            assertArrayEquals(new char[holder.length],holder);
            assertTrue(eyes.stream().anyMatch(v->"Save".equals(v.getContentDescription())));
            assertFalse(eyes.stream().anyMatch(v->"Lock".equals(v.getContentDescription())));
            var name="Avery".toCharArray();
            var address="10 Example St".toCharArray();
            itemEdit.invoke(a,LocalKind.Identity,new LocalRow("fixture",LocalKind.Identity,"Personal",false,false),
                new LocalEditFields.Identity(name,"a@example.org".toCharArray(),"5550100".toCharArray(),address),back);
            capture(a,"identity-edit");
            fields.clear();eyes.clear();scan(decor);
            assertArrayEquals(new char[name.length],name);
            assertArrayEquals(new char[address.length],address);
            assertEquals(List.of("Personal","Avery","a@example.org","5550100","10 Example St"),
                fields.stream().map(v->v.getText().toString()).toList());
            assertTrue(eyes.stream().anyMatch(v->"Save".equals(v.getContentDescription())));
            assertFalse(eyes.stream().anyMatch(v->"Lock".equals(v.getContentDescription())));
            var noteEdit=MainActivity.class.getDeclaredMethod("noteEditor",NoteKind.class,NoteRow.class,char[].class);
            noteEdit.setAccessible(true);
            noteEdit.invoke(a,NoteKind.Note,new NoteRow("fixture","Trip",false,false,false),"Flight details\nGate 11".toCharArray());
            capture(a,"note-edit");
            fields.clear();eyes.clear();scan(decor);
            assertEquals(List.of("Trip","Flight details\nGate 11"),fields.stream().map(v->v.getText().toString()).toList());
            assertTrue(eyes.stream().anyMatch(v->"Save".equals(v.getContentDescription())));
            assertFalse(eyes.stream().anyMatch(v->"Lock".equals(v.getContentDescription())));
            var entry=new Authenticator("1","Example","Example","alex@example.org",false,false);
            var code=MainActivity.class.getDeclaredMethod("codeDetail",Authenticator.class,kotlin.jvm.functions.Function0.class);
            code.setAccessible(true);
            code.invoke(a,entry,back);
            eyes.clear();
            scan(decor);
            assertFalse(eyes.stream().anyMatch(b->"Show code".equals(b.getContentDescription())));
            assertTrue(eyes.stream().anyMatch(b->"Copy code".equals(b.getContentDescription())));
            code.invoke(a,new Authenticator("2","Example","Example","alex@example.org",true,false),back);
            eyes.clear();
            scan(decor);
            assertFalse(eyes.stream().anyMatch(b->"Copy code".equals(b.getContentDescription())));
            var enroll=MainActivity.class.getDeclaredMethod("enrollCode");
            enroll.setAccessible(true);
            enroll.invoke(a);
            capture(a,"enroll");
            fields.clear();eyes.clear();
            scan(decor);
            assertEquals(4, fields.size());
            assertEquals(3L, fields.stream().filter(View::isShown).count());
            assertNotNull(fields.get(2).getTransformationMethod());
            assertFalse(fields.get(3).isShown());
            assertEquals("30",fields.get(3).getText().toString());

            var buttons=new ArrayList<NativeMaterialButtonView>();
            var choices=new ArrayList<NativeSegmentedChoice>();
            collect(decor,NativeMaterialButtonView.class,buttons);
            collect(decor,NativeSegmentedChoice.class,choices);
            var advanced=eyes.stream().filter(b->"Collapsed".equals(String.valueOf(b.getStateDescription())))
                .findFirst().orElseThrow();
            assertEquals(2,choices.size());
            assertTrue(choices.stream().noneMatch(View::isShown));
            assertTrue(advanced.performClick());
            clock.idle();
            capture(a,"enroll-advanced");
            assertEquals("Expanded",advanced.getStateDescription());
            assertTrue(choices.stream().allMatch(View::isShown));
            assertTrue(fields.get(3).isShown());
            assertEquals(3,choices.get(0).getChildCount());
            assertEquals(2,choices.get(1).getChildCount());
            assertTrue(choices.get(0).getChildAt(1).performClick());
            assertTrue(choices.get(1).getChildAt(1).performClick());
            fields.get(3).setText("45");
            assertTrue(advanced.performClick());
            clock.idle();
            capture(a,"enroll-collapsed");
            assertEquals("Collapsed",advanced.getStateDescription());
            assertFalse(fields.get(3).isShown());
            assertTrue(choices.stream().noneMatch(View::isShown));
            assertTrue(advanced.performClick());
            clock.idle();
            capture(a,"enroll-reopened");
            assertEquals("45",fields.get(3).getText().toString());
            assertTrue(choices.get(0).getChildAt(1).createAccessibilityNodeInfo().isChecked());
            assertTrue(choices.get(1).getChildAt(1).createAccessibilityNodeInfo().isChecked());
            assertNotNull(fields.get(2).getTransformationMethod());
        }
    }

    @Test public void pauseAndCancelPromptPreserveVault() throws Exception {
        try(var ctrl=Robolectric.buildActivity(MainActivity.class).setup()) {
            ctrl.windowFocusChanged(true);
            var a=ctrl.get();
            var clock=Shadows.shadowOf(Looper.getMainLooper());
            for(int i=0;i<100&&eyes.isEmpty();i++){
                Thread.sleep(10);clock.idle();scan(a.getWindow().getDecorView());
            }
            var state=MainActivity.class.getDeclaredField("unlocked");
            var expires=MainActivity.class.getDeclaredField("expires");
            var auth=MainActivity.class.getDeclaredMethod("getBiometrics");
            var pending=BiometricUnlock.class.getDeclaredField("pending");
            var busy=MainActivity.class.getDeclaredField("busy");
            for(var field:List.of(state,expires,pending,busy))field.setAccessible(true);
            auth.setAccessible(true);
            state.setBoolean(a,true);
            expires.setLong(a,android.os.SystemClock.elapsedRealtime()+10000);
            var key=(BiometricUnlock)auth.invoke(a);
            var signal=new android.os.CancellationSignal();
            pending.set(key,signal);
            busy.setBoolean(a,true);
            ctrl.pause();
            assertFalse(signal.isCanceled());
            ctrl.resume();
            assertTrue(state.getBoolean(a));
            ctrl.pause().stop();
            assertTrue(signal.isCanceled());
            assertFalse(busy.getBoolean(a));
            assertTrue(state.getBoolean(a));
        }
    }

    @Test public void manualLockRevokesRestore() throws Exception {
        try(var ctrl=Robolectric.buildActivity(MainActivity.class).setup()) {
            var a=ctrl.get();
            var prefs=a.getSharedPreferences("screen-session",0);
            prefs.edit().putBoolean("enabled",true).putString("personal.screen","bogus").commit();
            var session=new ScreenSession(a,new LoginSession(a));
            assertFalse(session.available());
            assertThrows(Exception.class,session::restore);
            var lock=MainActivity.class.getDeclaredMethod("lockNow");
            lock.setAccessible(true);
            lock.invoke(a);
            assertFalse(session.getSaved());
            var suppress=MainActivity.class.getDeclaredField("suppressResume");
            var admitted=MainActivity.class.getDeclaredField("resumeAdmitted");
            suppress.setAccessible(true);admitted.setAccessible(true);
            assertTrue(suppress.getBoolean(a));
            assertFalse(admitted.getBoolean(a));
            var offer=MainActivity.class.getDeclaredField("offerBiometric");
            offer.setAccessible(true);
            assertFalse(offer.getBoolean(a));
            ctrl.pause().stop();
            assertTrue(offer.getBoolean(a));
        }
    }

    @Test public void automaticOptOutSurvivesRecreation() {
        try(var ctrl=Robolectric.buildActivity(MainActivity.class).setup()) {
            var a=ctrl.get();
            var unlock=new BiometricUnlock(a);
            assertTrue(unlock.getAutomatic());
            a.getSharedPreferences("biometric",0).edit().putString("personal.unlock","test").commit();
            unlock.setAutomatic(false);
            unlock.enroll("synthetic".toCharArray());
            var again=new BiometricUnlock(a);
            assertFalse(again.getAutomatic());
            assertFalse(again.getEnabled());
            again.setAutomatic(true);
            assertFalse(again.getEnabled());
        }
    }

    @Test public void envelopeRoundtrip() throws Exception {
        var generator=java.security.KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        var pair=generator.generateKeyPair();
        var pass="🍐é".repeat(150).toCharArray();
        var envelope=PasswordEnvelope.INSTANCE;
        var blob=envelope.seal(pair.getPublic(),pass);
        assertArrayEquals(pass,envelope.open(envelope.decryptor(pair.getPrivate()),blob));
    }

    @Test public void pausedRestoreAndExplicitIdentity() throws Exception {
        try(var ctrl=Robolectric.buildActivity(MainActivity.class).setup()) {
            var a=ctrl.get();
            var prefs=a.getSharedPreferences("screen-session",0);
            prefs.edit().putBoolean("enabled",true).putString("personal.screen","pending").commit();
            var pair=MainActivity.class.getDeclaredMethod("pairedAccount");
            pair.setAccessible(true);
            var link=a.getSharedPreferences("centeral",0);
            link.edit().clear().commit();
            assertNull(pair.invoke(a));
            link.edit().putString("account","invalid").commit();
            assertNull(pair.invoke(a));
            String configured="a".repeat(64);
            link.edit().putString("account",configured).commit();
            assertEquals(configured, pair.invoke(a));
            link.edit().putBoolean("off",true).commit();
            assertNull(pair.invoke(a));
            ctrl.pause();
            assertTrue(prefs.contains("personal.screen"));
        }
    }
}
