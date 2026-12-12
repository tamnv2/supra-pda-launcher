package vn.supra.dolab;
import android.app.*;
import android.app.admin.DevicePolicyManager;
import android.content.*;
import android.content.pm.*;
import android.os.*;
import android.provider.Settings;
import android.widget.*;
import java.text.SimpleDateFormat;
import java.util.*;
public final class MainActivity extends Activity {
 private static final String TARGET="vn.supra.dolab.target";
 private DevicePolicyManager dpm; private ComponentName admin;
 private TextView status, logView; private EditText scan;
 private final Handler handler=new Handler(Looper.getMainLooper());
 private final Runnable timeout=()->run("Hết thời gian kiosk",this::endKiosk);
 private final StringBuilder log=new StringBuilder();
 private interface Op {void go() throws Exception;}
 @Override public void onCreate(Bundle b) {
  super.onCreate(b); dpm=getSystemService(DevicePolicyManager.class); admin=new ComponentName(this,AdminReceiver.class);
  log.append(getPreferences(0).getString("log",""));
  ScrollView s=new ScrollView(this); LinearLayout l=new LinearLayout(this); l.setOrientation(LinearLayout.VERTICAL); int p=(int)(16*getResources().getDisplayMetrics().density); l.setPadding(p,p,p,p);
  TextView title=new TextView(this); title.setText("SUPRA DEVICE OWNER LAB 0.2.0"); title.setTextSize(21); l.addView(title);
  status=new TextView(this); status.setTextSize(15); l.addView(status);
  button(l,"Làm mới thông tin",()->{});
  button(l,"THOÁT KIOSK / DỌN CHÍNH SÁCH LAB",this::cleanup);
  button(l,"Đọc Serial bằng API",()->{requireOwner(); String v=readSerial(); if(v==null||v.isEmpty()||Build.UNKNOWN.equalsIgnoreCase(v))throw new IllegalStateException("Serial unavailable"); record("Serial API đọc được (không lưu Serial vào log)");});
  button(l,"Đặt HOME thử nghiệm",()->confirm("Chỉ đặt HOME trên PDA thử nghiệm được phép quản trị. Có nút dọn chính sách.",this::setHome));
  button(l,"Gỡ HOME thử nghiệm",this::clearHome);
  button(l,"Khóa app TARGET thử nghiệm",()->suspend(true));
  button(l,"Mở khóa app TARGET",()->suspend(false));
  button(l,"Mở app TARGET",()->{Intent i=getPackageManager().getLaunchIntentForPackage(TARGET);if(i==null)throw new IllegalStateException("Cần cài APK TARGET"); startActivity(i);});
  button(l,"Kiosk thử 30 giây",()->confirm("Chỉ thử trên máy LAB. Tự thoát theo timer khi tiến trình hoạt động; có alarm dự phòng không bảo đảm đúng thời điểm. Giữ ADB, Safe Mode và Settings.",this::startKiosk));
  button(l,"Thoát kiosk ngay",this::endKiosk);
  scan=new EditText(this);scan.setSingleLine(true);scan.setHint("Quét mã thử tại đây (keyboard wedge)");l.addView(scan);
  button(l,"Kiểm tra chuỗi quét",()->{if(scan.getText().length()==0)throw new IllegalStateException("Chưa nhận mã");record("Nhận chuỗi dài "+scan.getText().length()+" ký tự (không lưu nội dung)");scan.setText("");});
  button(l,"Mở Cài đặt Android",()->startActivity(new Intent(Settings.ACTION_SETTINGS)));
  button(l,"Chọn HOME Android",()->startActivity(new Intent(Settings.ACTION_HOME_SETTINGS)));
  button(l,"SAO CHÉP BÁO CÁO LAB",()->{String report="SUPRA DO LAB 0.2.0\nModel: "+Build.MODEL+"\nAndroid: "+Build.VERSION.RELEASE+"\nOwner: "+owner()+"\n"+battery()+"\n"+log;getSystemService(ClipboardManager.class).setPrimaryClip(ClipData.newPlainText("LAB",report));});
  button(l,"THU HỒI DEVICE OWNER LAB",()->confirm("Chỉ thu hồi quyền của chính LAB. Không xóa dữ liệu thiết bị.",()->{requireOwner();cleanup();dpm.clearDeviceOwnerApp(getPackageName());if(owner())throw new IllegalStateException("Vẫn còn Device Owner");}));
  logView=new TextView(this);l.addView(logView);s.addView(l);setContentView(s);
  // If Android recreates this Activity during a LAB lock session, prefer recovery.
  if(owner() && lockState()!=ActivityManager.LOCK_TASK_MODE_NONE)run("Phục hồi phiên kiosk",this::endKiosk);
  refresh();
 }
 @Override protected void onResume(){super.onResume();if(status!=null)refresh();}
 @Override public void onBackPressed(){if(lockState()!=ActivityManager.LOCK_TASK_MODE_NONE&&owner()){run("Thoát bằng Back",this::endKiosk);return;}super.onBackPressed();}
 private void button(LinearLayout l,String name,Op op){Button b=new Button(this);b.setAllCaps(false);b.setText(name);b.setOnClickListener(v->run(name,op));l.addView(b);}
 private void confirm(String msg,Op op){new AlertDialog.Builder(this).setMessage(msg).setNegativeButton("Hủy",null).setPositiveButton("Thử",(d,w)->run("Thao tác đã xác nhận",op)).show();}
 private void run(String name,Op op){try{op.go();record("OK: "+name);}catch(Exception e){record("FAIL: "+name+" / "+e.getClass().getSimpleName());new AlertDialog.Builder(this).setTitle("Không thành công").setMessage(e.toString()).setPositiveButton("OK",null).show();}refresh();}
 private void record(String v){log.append(new SimpleDateFormat("HH:mm:ss",Locale.US).format(new Date())).append(" ").append(v).append("\n");if(log.length()>12000)log.delete(0,log.length()-12000);getPreferences(0).edit().putString("log",log.toString()).apply();}
 // Device Owner plus READ_PHONE_STATE is a documented exception on Android 10/11.
 @android.annotation.SuppressLint("MissingPermission")
 private String readSerial(){requireOwner(); if(checkSelfPermission(android.Manifest.permission.READ_PHONE_STATE)!=PackageManager.PERMISSION_GRANTED)throw new SecurityException("Cần cấp quyền Điện thoại cho LAB");return Build.getSerial();}
 private boolean owner(){return dpm.isDeviceOwnerApp(getPackageName());}
 private void requireOwner(){if(!owner())throw new IllegalStateException("LAB chưa có Device Owner");}
 private int lockState(){return getSystemService(ActivityManager.class).getLockTaskModeState();}
 private String battery(){Intent i=registerReceiver(null,new IntentFilter(Intent.ACTION_BATTERY_CHANGED));return i==null?"Battery: unknown":"Battery: "+i.getIntExtra(BatteryManager.EXTRA_LEVEL,-1)+" / "+i.getIntExtra(BatteryManager.EXTRA_SCALE,-1)+"; plugged="+i.getIntExtra(BatteryManager.EXTRA_PLUGGED,-1)+"; status="+i.getIntExtra(BatteryManager.EXTRA_STATUS,-1);}
 private boolean targetInstalled(){try{getPackageManager().getPackageInfo(TARGET,0);return true;}catch(PackageManager.NameNotFoundException e){return false;}}
 private void refresh(){String serial="Không có quyền";if(owner())try{serial=readSerial();}catch(RuntimeException e){serial=e.getClass().getSimpleName();}
 ResolveInfo home=getPackageManager().resolveActivity(new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME),PackageManager.MATCH_DEFAULT_ONLY);
 String target="Chưa cài";if(targetInstalled())try{target=getPackageManager().isPackageSuspended(TARGET)?"SUSPENDED":"OPEN";}catch(Exception e){target="UNKNOWN";}
 status.setText("Model: "+Build.MODEL+"\nAndroid: "+Build.VERSION.RELEASE+" / SDK "+Build.VERSION.SDK_INT+"\nFirmware: "+Build.DISPLAY+"\nDevice Owner: "+owner()+"\nSerial: "+serial+"\nHOME: "+(home==null?"Unknown":home.activityInfo.packageName)+"\nLock Task: "+lockState()+" (0=none; 1=locked; 2=pinned)\nTARGET: "+target+"\n"+battery());logView.setText(log);}
 private void setHome(){requireOwner();IntentFilter f=new IntentFilter(Intent.ACTION_MAIN);f.addCategory(Intent.CATEGORY_HOME);f.addCategory(Intent.CATEGORY_DEFAULT);dpm.addPersistentPreferredActivity(admin,f,new ComponentName(this,MainActivity.class));}
 private void clearHome(){requireOwner();dpm.clearPackagePersistentPreferredActivities(admin,getPackageName());}
 private void suspend(boolean v) throws Exception {requireOwner();if(!targetInstalled())throw new IllegalStateException("Chưa cài TARGET");String[] failed=dpm.setPackagesSuspended(admin,new String[]{TARGET},v);if(failed.length!=0||getPackageManager().isPackageSuspended(TARGET)!=v)throw new IllegalStateException("Không xác minh được trạng thái TARGET");}
 private PendingIntent alarm(){return PendingIntent.getBroadcast(this,11,new Intent(this,RollbackReceiver.class),PendingIntent.FLAG_UPDATE_CURRENT|PendingIntent.FLAG_IMMUTABLE);}
 private void startKiosk(){requireOwner();if(lockState()!=ActivityManager.LOCK_TASK_MODE_NONE)throw new IllegalStateException("Đã có phiên kiosk");getSystemService(AlarmManager.class).setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP,SystemClock.elapsedRealtime()+45000,alarm());dpm.setLockTaskPackages(admin,new String[]{getPackageName()});try{startLockTask();if(lockState()!=ActivityManager.LOCK_TASK_MODE_LOCKED)throw new IllegalStateException("Chưa vào LOCKED");handler.postDelayed(timeout,30000);}catch(RuntimeException e){endKiosk();throw e;}}
 private void endKiosk(){requireOwner();handler.removeCallbacks(timeout);try{if(lockState()!=ActivityManager.LOCK_TASK_MODE_NONE)stopLockTask();}finally{dpm.setLockTaskPackages(admin,new String[0]);getSystemService(AlarmManager.class).cancel(alarm());}}
 private void cleanup() throws Exception {requireOwner();endKiosk();clearHome();if(targetInstalled())suspend(false);}
}
