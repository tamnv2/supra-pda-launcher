package vn.supra.dolab.target;
public final class TargetActivity extends android.app.Activity {
 @Override public void onCreate(android.os.Bundle b){super.onCreate(b);android.widget.TextView t=new android.widget.TextView(this);t.setText("LAB TARGET - ứng dụng vô hại để kiểm thử suspend");t.setTextSize(24);setContentView(t);}
}