package org.pqtracker.tlsprobe;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import java.net.HttpURLConnection;
import java.net.URL;

/** Opens one HTTPS connection to each host and closes it. The ClientHello on the wire is the measurement. */
public class MainActivity extends Activity {
  static final String[] HOSTS = {"prod-nginz-https.wire.com", "discord.com", "secure.viber.com", "static.whatsapp.net",
      "cdn.signal.org", "b-graph.facebook.com", "app.element.io", "web.threema.ch"};

  @Override protected void onCreate(Bundle b) {
    super.onCreate(b);
    Provider.install();   // flavour-specific: no-op for "platform", inserts bundled Conscrypt for "bundled"
    new Thread(() -> {
      for (String h : HOSTS) {
        try {
          HttpURLConnection c = (HttpURLConnection) new URL("https://" + h + "/").openConnection();
          c.setConnectTimeout(10000); c.setReadTimeout(10000); c.setInstanceFollowRedirects(false);
          Log.i("tlsprobe", h + " -> " + c.getResponseCode());
          c.disconnect();
        } catch (Exception e) { Log.i("tlsprobe", h + " -> " + e); }
      }
      Log.i("tlsprobe", "done");
    }).start();
  }
}
