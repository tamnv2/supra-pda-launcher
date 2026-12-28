package vn.supra.pdalauncher;

import android.app.Activity;
import android.graphics.Color;
import android.os.Bundle;
import android.view.Gravity;
import android.view.ViewGroup;
import android.widget.LinearLayout;
import android.widget.TextView;

/** Full-screen Device Owner LockTask surface. Back/Home cannot bypass lock task. */
public class LockActivity extends Activity {
    private static volatile boolean active;
    private static volatile LockActivity current;
    @Override protected void onCreate(Bundle state){
        super.onCreate(state);
        current=this;
        LinearLayout root=new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);root.setGravity(Gravity.CENTER);root.setBackgroundColor(Color.rgb(16,20,24));
        TextView title=new TextView(this);title.setText("PDA ĐANG BỊ KHÓA");title.setTextColor(Color.WHITE);
        title.setTextSize(28);title.setGravity(Gravity.CENTER);
        TextView detail=new TextView(this);detail.setTextColor(Color.rgb(210,214,220));detail.setTextSize(16);
        detail.setGravity(Gravity.CENTER);detail.setPadding(48,32,48,0);
        String reason=getIntent()==null?"":getIntent().getStringExtra("reason");
        detail.setText(reason==null||reason.trim().isEmpty()
            ?"Thiết bị đang bị khóa bởi quản trị.\nVui lòng liên hệ quản trị viên."
            :"Thiết bị đang bị khóa bởi quản trị.\n"+reason.trim());
        TextView instruction=new TextView(this);
        instruction.setText(LauncherUiDecisions.LOCK_INSTRUCTION_TEXT);
        instruction.setTextColor(Color.rgb(255,224,130));
        instruction.setTextSize(18);
        instruction.setTypeface(android.graphics.Typeface.DEFAULT,android.graphics.Typeface.BOLD);
        instruction.setGravity(Gravity.CENTER);
        instruction.setSingleLine(false);
        instruction.setPadding(48,28,48,0);
        root.addView(title);root.addView(detail,new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,ViewGroup.LayoutParams.WRAP_CONTENT));
        root.addView(instruction,new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,ViewGroup.LayoutParams.WRAP_CONTENT));
        setContentView(root);
        if(EnterprisePolicy.isOwner(this))try{startLockTask();}catch(RuntimeException ignored){ }
    }
    @Override protected void onResume(){
        super.onResume();active=true;current=this;
        if(EnterprisePolicy.isOwner(this))try{startLockTask();}catch(RuntimeException ignored){ }
    }
    @Override protected void onPause(){super.onPause();active=false;}
    @Override public void onBackPressed(){/* lock screen cannot be dismissed by back */}
    @Override protected void onDestroy(){
        active=false;if(current==this)current=null;
        try{stopLockTask();}catch(RuntimeException ignored){ }
        super.onDestroy();
    }
    static boolean isActive(){return active;}
    static void dismiss(){
        LockActivity a=current;
        if(a!=null)a.runOnUiThread(()->{try{a.stopLockTask();}catch(RuntimeException ignored){ }a.finish();});
    }
}
