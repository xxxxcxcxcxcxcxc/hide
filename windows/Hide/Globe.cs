using System.Text.Json;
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

    public Globe()
    {
        Height = 270;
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
        double r = Math.Min(ActualWidth * 0.48, ActualHeight * 0.92);
        var center = new Point(ActualWidth / 2, r + 18);
        var sky = new RadialGradientBrush(Color.FromRgb(65, 66, 69), Color.FromRgb(15, 16, 19))
            { GradientOrigin = new Point(0.36, 0.18), RadiusX = 0.74, RadiusY = 0.8 };
        dc.DrawEllipse(sky, new Pen(Brushes.DimGray, 1), center, r, r);
        var path = new StreamGeometry();
        using (var g = path.Open())
        {
            const double rad = Math.PI / 180;
            double tilt = 24 * rad;
            foreach (var segment in Coast)
            {
                bool start = true;
                foreach (var coord in segment)
                {
                    double lon = (coord[0] - longitude) * rad, lat = coord[1] * rad;
                    double x = Math.Cos(lat) * Math.Sin(lon), y = Math.Sin(lat), z = Math.Cos(lat) * Math.Cos(lon);
                    if (z * Math.Cos(tilt) + y * Math.Sin(tilt) < 0) { start = true; continue; }
                    var p = new Point(center.X + r * x, center.Y - r * (y * Math.Cos(tilt) - z * Math.Sin(tilt)));
                    if (start) g.BeginFigure(p, false, false);
                    else g.LineTo(p, true, true);
                    start = false;
                }
            }
        }
        path.Freeze();
        dc.DrawGeometry(null, new Pen(new SolidColorBrush(Color.FromRgb(166, 167, 168)), 0.85), path);
    }
}
