using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Xml.Linq;

namespace Hide.Desktop;

// The bundled Mac artwork uses only paths, rectangles, circles and one translation.
internal static class Brand
{
    private static readonly Dictionary<string, DrawingImage> Images = [];
    internal static Image Image(string name, double width)
    {
        if (!Images.TryGetValue(name,out var drawing))
        {
            using var stream = Application.GetResourceStream(new Uri("Brand/"+name+".svg", UriKind.Relative)).Stream;
            var svg = XElement.Load(stream);
            var group = new DrawingGroup();
            double N(XElement e,string field) => double.Parse(e.Attribute(field)?.Value ?? "0", CultureInfo.InvariantCulture);
            Brush? B(XElement e,string key) => e.Attribute(key)?.Value is string hex && hex!="none" ?
                new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex)) : null;
            foreach (var element in svg.Descendants())
            {
                var geom = element.Name.LocalName switch {
                    "rect" => (Geometry)new RectangleGeometry(new Rect(N(element,"x"),N(element,"y"),N(element,"width"),N(element,"height")), N(element,"rx"),N(element,"rx")),
                    "path" => Geometry.Parse(element.Attribute("d")!.Value),
                    "circle" => new EllipseGeometry(new Point(N(element,"cx"),N(element,"cy")),N(element,"r"),N(element,"r")),
                    _ => null
                };
                if (geom == null) continue;
                if (element.Parent?.Attribute("transform")?.Value == "translate(28 28)") {
                    geom = geom.Clone(); geom.Transform = new TranslateTransform(28,28);
                }
                var pen = B(element,"stroke") is Brush brush ? new Pen(brush,N(element,"stroke-width")) : null;
                if (pen != null && element.Attribute("stroke-linecap")?.Value == "round")
                    pen.StartLineCap = pen.EndLineCap = PenLineCap.Round;
                group.Children.Add(new GeometryDrawing(B(element,"fill"),pen,geom));
            }
            drawing = new DrawingImage(group);
            drawing.Freeze();
            Images.Add(name,drawing);
        }
        return new Image { Source=drawing, Width=width, VerticalAlignment=VerticalAlignment.Center };
    }
}
