using System.Text.Json;
using System.Net;
using System.IO;
using System.Globalization;
using MaxMind.Db;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media;

namespace Hide.Desktop;

internal sealed class Globe : FrameworkElement
{
    private static readonly double[][][] Coast = ReadCoast();
    private double longitude = 16;
    private Point last;
    private static double[][][] ReadCoast()
    {
        using var stream = Application.GetResourceStream(new Uri("world-coast.json", UriKind.Relative)).Stream;
        return JsonSerializer.Deserialize<double[][][]>(stream)!;
    }

    private readonly List<(double Lon, double Lat, string Name)> stops=[];
    private static readonly Lazy<Reader?> City = new(() => {
        string path=System.IO.Path.Combine(AppContext.BaseDirectory,"city.mmdb");
        return File.Exists(path) ? new Reader(path) : null;
    });
    private void Add(string? address)
    {
        if(!IPAddress.TryParse(address,out var ip)) return;
        try {
            var item=City.Value?.Find<Dictionary<string,object>>(ip);
            if(item == null || item.GetValueOrDefault("location") is not IDictionary<string,object> location) return;
            string label=address;
            if(item.GetValueOrDefault("city") is IDictionary<string,object> city &&
                city["names"] is IDictionary<string,object> names && names.TryGetValue("en",out var name)) label=name.ToString()!;
            if(location.TryGetValue("latitude",out var lat) && location.TryGetValue("longitude",out var lon))
                stops.Add((Convert.ToDouble(lon),Convert.ToDouble(lat),label));
        } catch (Exception) { /* Unknown positions stay off the globe. */ }
    }
    public Globe(string? before,string? server,string? exit)
    {
        Add(before);Add(server);Add(exit);
        if (stops.Count>0) longitude=stops.Average(s=>s.Lon);
        Height = 305;
        ClipToBounds = true;
        Cursor = Cursors.Hand;
        Focusable = true;
        MouseLeftButtonDown += (_, e) => { last = e.GetPosition(this); CaptureMouse(); Focus(); };
        MouseLeftButtonUp += (_, _) => ReleaseMouseCapture();
        MouseMove += (_, e) =>
        {
            if (!IsMouseCaptured) return;
            var p = e.GetPosition(this);
            longitude -= (p.X - last.X) * 0.3;
            last = p;
            InvalidateVisual();
        };
        KeyDown += (_, e) =>
        {
            if (e.Key is not (Key.Left or Key.Right)) return;
            longitude += e.Key == Key.Left ? -10 : 10;
            e.Handled = true;
            InvalidateVisual();
        };
    }

    protected override void OnRender(DrawingContext dc)
    {
        const double rad=Math.PI/180;
        double tilt = (stops.Count == 0 ? 18 : stops.Average(s=>s.Lat))*rad;
        double zoom = stops.Count==0 ? 0.48 : Math.Clamp(0.36/Math.Max(0.06,stops.Max(p=>
            Math.Max(Math.Abs((p.Lon-longitude)*rad),Math.Abs(p.Lat*rad-tilt)*2.6))),0.41,4);
        double r = ActualWidth*zoom;
        var center = new Point(ActualWidth/2, stops.Count==0 ? r+12 : ActualHeight/2);
        Point? Project(double lng,double latitude)
        {
            double lon=(lng-longitude)*rad,lat=latitude*rad;
            double x=Math.Cos(lat)*Math.Sin(lon),y=Math.Sin(lat),z=Math.Cos(lat)*Math.Cos(lon);
            if(z*Math.Cos(tilt)+y*Math.Sin(tilt)<0) return null;
            return new Point(center.X+r*x,center.Y-r*(y*Math.Cos(tilt)-z*Math.Sin(tilt)));
        }
        var sky = new RadialGradientBrush(Color.FromRgb(58,49,48),Color.FromRgb(25,25,27))
            { GradientOrigin = new Point(0.36,0.18),RadiusX=0.74,RadiusY=0.8 };
        dc.DrawEllipse(sky,new Pen(Brushes.DimGray,1),center,r,r);
        var grid=new Pen(new SolidColorBrush(Color.FromArgb(29,255,255,255)),0.65);
        for (int k=-180;k<180;k+=15)
        {
            Point? lastLat=null,lastLon=null;
            for(int n=-180;n<=180;n+=2)
            {
                var p=Project(n,Math.Clamp(k,-90,90));
                if(lastLat is Point a && p is Point b) dc.DrawLine(grid,a,b);
                lastLat=p;
                if(Math.Abs(n)>90) continue;
                var q=Project(k,n);
                if(lastLon is Point c && q is Point d) dc.DrawLine(grid,c,d);
                lastLon=q;
            }
        }
        var path=new StreamGeometry();
        using (var g=path.Open())
        foreach(var segment in Coast)
        {
            bool start=true,closed=segment.All(v=>Project(v[0],v[1])!=null);
            foreach(var coord in segment)
            {
                if(Project(coord[0],coord[1]) is not Point p) {start=true;continue;}
                if(start) g.BeginFigure(p,closed,closed);
                else g.LineTo(p,true,true);
                start=false;
            }
        }
        path.Freeze();
        dc.DrawGeometry(new SolidColorBrush(Color.FromArgb(24,230,230,230)),
            new Pen(new SolidColorBrush(Color.FromRgb(134,131,130)),0.85),path);
        var stripe=new Pen(new SolidColorBrush(Color.FromArgb(12,255,255,255)),1);
        for(int y=0;y<ActualHeight;y+=4) dc.DrawLine(stripe,new Point(0,y),new Point(ActualWidth,y));
        var coral=new SolidColorBrush(Color.FromRgb(255,104,74));
        Point? previous=null;
        var labels=new List<Rect>();
        foreach(var stop in stops)
        {
            if(Project(stop.Lon,stop.Lat) is not Point end) {previous=null;continue;}
            if(previous is Point from)
            {
                var curve=new StreamGeometry();
                using(var ctx=curve.Open())
                {
                    ctx.BeginFigure(from,false,false);
                    ctx.QuadraticBezierTo(new Point((from.X+end.X)/2,Math.Min(from.Y,end.Y)-48),end,true,false);
                }
                dc.DrawGeometry(null,new Pen(coral,2.2),curve);
            }
            previous=end;
            dc.DrawEllipse(coral,null,end,6,6);dc.DrawEllipse(Brushes.White,null,end,2.5,2.5);
            var text=new FormattedText(stop.Name,CultureInfo.CurrentUICulture,FlowDirection.LeftToRight,
                new Typeface("Segoe UI Semibold"),13,Brushes.White,VisualTreeHelper.GetDpi(this).PixelsPerDip);
            var label=new Rect(new Point(Math.Max(2,Math.Min(end.X+10,ActualWidth-text.Width-5)),end.Y-19),
                new Size(text.Width+4,text.Height+4));
            while(labels.Any(x=>x.IntersectsWith(label))) label.Offset(0,23);
            labels.Add(label);dc.DrawText(text,label.TopLeft);
        }
    }
}
