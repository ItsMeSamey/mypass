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
import java.time.Duration;
import smallthingz.ui.components.NativeStandardIconButtonView;
import smallthingz.ui.components.NativeTextField;
import smallthingz.ui.components.NativeMaterialButtonView;
import smallthingz.ui.components.NativeSegmentedChoice;

@RunWith(RobolectricTestRunner.class)
@Config(sdk=35)
public class FieldsTest {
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
            assertNotNull(icon.getMonochrome());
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
            for(int i=0;i<100&&switches(decor)<3;i++){Thread.sleep(10);clock.idle();}
            assertEquals(3,switches(decor));
            capture(a,"settings");
            var rows=MainActivity.class.getDeclaredMethod("showRows",List.class,boolean.class,String.class,boolean.class);
            rows.setAccessible(true);
            rows.invoke(a,List.of(),false,"",false);
            capture(a,"empty");
            var login=new LoginRow("01","Mail","https://mail.example.org","alex@example.org",false,false);
            rows.invoke(a,List.of(login,
                new LoginRow("02","Calendar","https://example.org","alex@example.org",false,false),
                new LoginRow("03","Studio","https://example.net","work",false,false),
                new LoginRow("04","Library","https://library.example.org","",false,false)),false,"",false);
            capture(a,"list");
            fields.clear();
            scan(a.getWindow().getDecorView());
            var search=fields.get(0); search.setText("mail");
            var update=MainActivity.class.getDeclaredField("updateList");
            update.setAccessible(true);
            @SuppressWarnings("unchecked")
            var refresh=(kotlin.jvm.functions.Function1<List<LoginRow>,kotlin.Unit>)update.get(a);
            refresh.invoke(List.of());
            assertTrue(search.isAttachedToWindow());
            assertEquals("mail", search.getText().toString());
            refresh.invoke(List.of(login));
            var detail=MainActivity.class.getDeclaredMethod("detail",LoginRow.class,kotlin.jvm.functions.Function0.class);
            detail.setAccessible(true);
            detail.invoke(a,login,(kotlin.jvm.functions.Function0<kotlin.Unit>)(()->kotlin.Unit.INSTANCE));
            capture(a,"detail");
            var edit=MainActivity.class.getDeclaredMethod("edit",LoginRow.class,kotlin.jvm.functions.Function0.class);
            edit.setAccessible(true);
            edit.invoke(a,null,back);
            capture(a,"edit");
            var codes=MainActivity.class.getDeclaredMethod("showCodes",List.class,boolean.class);
            codes.setAccessible(true);
            var entry=new Authenticator("1","Example","Example","alex@example.org",false,false);
            codes.invoke(a,List.of(entry),false);
            capture(a,"codes");
            var code=MainActivity.class.getDeclaredMethod("codeDetail",Authenticator.class,kotlin.jvm.functions.Function0.class);
            code.setAccessible(true);
            code.invoke(a,entry,back);
            eyes.clear();
            scan(decor);
            assertTrue(eyes.stream().anyMatch(b->"Show code".equals(b.getContentDescription())));
            assertTrue(eyes.stream().anyMatch(b->"Copy code".equals(b.getContentDescription())));
            code.invoke(a,new Authenticator("2","Example","Example","alex@example.org",true,false),back);
            eyes.clear();
            scan(decor);
            assertFalse(eyes.stream().anyMatch(b->"Copy code".equals(b.getContentDescription())));
            var enroll=MainActivity.class.getDeclaredMethod("enrollCode");
            enroll.setAccessible(true);
            enroll.invoke(a);
            capture(a,"enroll");
            fields.clear();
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
            var advanced=buttons.stream().filter(b->"Collapsed".equals(String.valueOf(b.getStateDescription())))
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
