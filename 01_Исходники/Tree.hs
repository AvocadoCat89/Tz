module Tree where

import Data.List (intercalate, isPrefixOf)
import Numeric (showFFloat)

import Model

-- Состояние относится к узлу перед выбором ветви. Это позволяет
-- при анализе восстановить, когда возник отказ и какое действие последовало.
data PathStep = PathStep
    { stepEvent       :: String
    , stepBranch      :: String
    , stepProbability :: Double
    , stepState       :: Maybe SystemState
    , stepMitigation  :: Maybe Mitigation
    }
    deriving (Eq, Show)

data Path = Path
    { pathSteps       :: [PathStep]
    , pathProbability :: Double
    , pathOutcome     :: Outcome
    }
    deriving (Eq, Show)

-- Вероятность маршрута равна произведению условных вероятностей его ветвей.
collectPaths :: EventTree -> [Path]
collectPaths = go [] 1
  where
    -- Шаги добавляются с начала списка при обходе. В листе возвращаем их
    -- в порядке от инициирующего события к конечному состоянию.
    go steps probability (End outcome) =
        [Path (reverse steps) probability outcome]
    go steps probability (Event name state _ branches) = concatMap follow branches
      where
        follow branch =
            let p = branchProbability branch
                step = PathStep name (branchLabel branch) p state (branchMitigation branch)
            in go (step : steps) (probability * p) (branchNext branch)

-- Условия в этой функции относятся к полному дереву. Фильтр может
-- убрать отдельные ветви и при этом сохраняет вероятности оставшихся.
validateTree :: EventTree -> [String]
validateTree (End _) = []
validateTree (Event name _ _ branches) =
    [prefix ++ "нет ветвей" | null branches]
    ++ [prefix ++ "вероятность вне диапазона [0, 1]"
       | any (\p -> not (p >= 0 && p <= 1)) probabilities]
    ++ [prefix ++ "сумма вероятностей = " ++ formatNumber 4 total
       | not (null branches), abs (total - 1.0) > 1e-9]
    ++ concatMap (validateTree . branchNext) branches
  where
    prefix = "Событие «" ++ name ++ "»: "
    probabilities = map branchProbability branches
    total = sum probabilities

-- Отступы в консоли показывают вложенность. Для ветви выводим вероятность
-- перехода, для листа — состояние, ущерб и последствия.
renderTree :: EventTree -> String
renderTree = unlines . draw ""
  where
    draw indent (End outcome) =
        [indent ++ "[КС] " ++ outcomeName outcome, stateLine indent (outcomeState outcome)]
        ++ maybe [] (\d -> [indent ++ "  Ущерб U: " ++ formatNumber 2 (damageValue d)])
            (outcomeDamage outcome)
        ++ map (\c -> indent ++ "  Последствие: " ++ consequenceName c ++ " " ++ consequenceType c)
            (outcomeConsequences outcome)
    draw indent (Event name state _ branches) =
        [indent ++ "[СОБЫТИЕ] " ++ name]
        ++ maybe [] (\s -> [stateLine indent s]) state
        ++ concatMap drawBranch branches
      where
        drawBranch branch =
            let description = indent ++ "  -> " ++ branchLabel branch
                    ++ " [p=" ++ formatNumber 3 (branchProbability branch) ++ "]"
                    ++ mitigationText (branchMitigation branch)
            in description : draw (indent ++ "      ") (branchNext branch)

    stateLine indent state = indent ++ "  Состояние: " ++ renderState state

renderState :: SystemState -> String
renderState state = intercalate ", "
    [label ++ "=" ++ if value then "да" else "нет" | (label, value) <- stateFields state]

-- В шагах p относится к отдельным переходам. В конце маршрута выводится
-- произведение этих вероятностей.
renderPath :: Path -> String
renderPath path =
    unlines (map renderStep (pathSteps path))
    ++ "P = " ++ formatNumber 4 (pathProbability path)
    ++ "\nКС: " ++ outcomeName (pathOutcome path) ++ "\n"
  where
    renderStep step = stepEvent step ++ " -> " ++ stepBranch step
        ++ " [p=" ++ formatNumber 3 (stepProbability step) ++ "]"
        ++ mitigationText (stepMitigation step)

mitigationText :: Maybe Mitigation -> String
mitigationText = maybe "" ((" | " ++) . mitigationLabel)

-- Причинное представление в консоли читает сначала итог, затем его причины.
renderFaultRoutes :: Attack -> EventTree -> String
renderFaultRoutes attack = concatMap one . collectPaths
  where
    one path =
        let outcome = pathOutcome path
            steps = pathSteps path
            status
                | attackFailureTrigger attack (outcomeState outcome) = "ОТКАЗ"
                | any ((== Just LimitConsequences) . stepMitigation) steps = "ОГРАНИЧЕННЫЙ ОТКАЗ КОМПОНЕНТА"
                | otherwise = "ПАРИРОВАННЫЙ ОТКАЗ"
            cause step = "  ← " ++ stepEvent step ++ " [" ++ stepBranch step
                ++ ", p прямого перехода=" ++ formatNumber 3 (stepProbability step) ++ "]"
        in unlines ([status ++ ". " ++ outcomeName outcome]
            ++ map (\c -> "  " ++ consequenceName c ++ " " ++ consequenceType c) (outcomeConsequences outcome)
            ++ map cause (reverse steps) ++ ["  P маршрута = " ++ formatNumber 8 (pathProbability path), ""])

-- Имя атаки задаёт инициирующее событие для всех представлений дерева.
-- Карточка пустого фильтра сохраняется тем же способом, что и обычная схема.
renderAttackDot :: Attack -> String -> Maybe EventTree -> String
renderAttackDot attack view tree =
    unlines
        [ "digraph EventTree {"
        , "  graph [rankdir=" ++ (if reversed then "BT" else "TB")
            ++ ", bgcolor=white, pad=0.40, nodesep=0.40, ranksep=0.56,"
            ++ " splines=polyline, labelloc=t, fontname=\"Arial\", fontsize=16, label="
            ++ dotLabel heading ++ "];"
        , "  node [fontname=\"Arial\", fontsize=11, margin=\"0.20,0.14\"];"
        , "  edge [fontname=\"Arial\", fontsize=10"
            ++ (if reversed then ", dir=back" else "") ++ "];"
        ]
        ++ body ++ "}\n"
  where
    heading = wrapText 72 (attackName attack) ++ [view, ""]
    reversed = any (`isPrefixOf` view) ["Отказы", "Парированные и ограниченные"]
    -- В причинном представлении одни и те же пути читаются от исхода к причине.
    -- p по-прежнему означает вероятность прямого перехода в дереве событий.
    body = case tree of
        Nothing -> "  empty [shape=box, style=\"rounded,filled\", fillcolor=\"#F1F5F9\","
            ++ " margin=\"0.42,0.30\", label=\"Подходящих маршрутов для этого фильтра нет.\"];\n"
        Just root ->
            let (drawing, _, _, leaves) = draw False 0 root
            in drawing ++ if reversed then "  { rank=same; " ++ unwords (map nodeId leaves) ++ " }\n" else ""

    -- Обход возвращает текст поддерева, следующий свободный номер
    -- и номер его корня. Последний нужен для стрелки из родительского узла.
    draw :: Bool -> Int -> EventTree -> (String, Int, Int, [Int])
    draw limited number (End outcome) =
        let failed = attackFailureTrigger attack (outcomeState outcome)
            status
                | failed = "ОТКАЗ"
                | reversed && limited = "ОГРАНИЧЕННЫЙ ОТКАЗ КОМПОНЕНТА"
                | reversed = "ПАРИРОВАННЫЙ ОТКАЗ"
                | otherwise = "УСПЕХ"
            fill
                | failed = "#FDEDEC"
                | reversed = "#FCF2D9"
                | otherwise = "#E8F5E9"
            labels = [status] ++ wrapText 46 (outcomeName outcome)
                ++ wrapText 46 (shortState (outcomeState outcome))
                ++ maybe [] (\d -> ["U = " ++ formatNumber 2 (damageValue d)]) (outcomeDamage outcome)
                ++ concatMap consequenceLines (outcomeConsequences outcome)
            -- Добавляем запас по ширине и высоте, особенно для длинных
            -- строк рядом с верхним и нижним краями эллипса.
            attrs = "shape=ellipse, style=filled, margin=\"0.34,0.24\", fillcolor=\"" ++ fill ++ "\""
        in (nodeLine number attrs labels, number + 1, number, [number])
    draw limited number (Event name state _ branches) =
        let initial = number == 0 && "Инициирующее событие." `isPrefixOf` name
            labels = wrapText 44 name ++ maybe [] (wrapText 44 . shortState) state
            color = if initial then "#D4E6EE" else "#EAF2F8"
            attrs = "shape=box, style=\"rounded,filled\", margin=\"0.22,0.16\", fillcolor=\"" ++ color ++ "\""
            (children, next, leaves) = drawBranches limited (number + 1) number branches
        in (nodeLine number attrs labels ++ children, next, number, leaves)

    drawBranches :: Bool -> Int -> Int -> [Branch] -> (String, Int, [Int])
    drawBranches _ next _ [] = ("", next, [])
    drawBranches limited next parent (branch : rest) =
        let branchLimited = limited || branchMitigation branch == Just LimitConsequences
            (child, nextChild, childId, childLeaves) = draw branchLimited next (branchNext branch)
            labels = wrapText 27 (branchLabel branch)
                ++ ["p=" ++ formatNumber 3 (branchProbability branch)]
                ++ maybe [] (wrapText 27 . mitigationLabel) (branchMitigation branch)
            edge = "  " ++ nodeId parent ++ " -> " ++ nodeId childId
                ++ " [label=" ++ dotLabel labels ++ "];\n"
            (siblings, finalNumber, siblingLeaves) = drawBranches limited nextChild parent rest
        in (child ++ edge ++ siblings, finalNumber, childLeaves ++ siblingLeaves)

    nodeLine number attrs labels =
        "  " ++ nodeId number ++ " [" ++ attrs ++ ", label=" ++ dotLabel labels ++ "];\n"

nodeId :: Int -> String
nodeId number = "n" ++ show number

-- Кавычки и переносы в русских подписях экранируются по правилам DOT,
-- иначе Graphviz может прочитать часть подписи как атрибут графа.
dotLabel :: [String] -> String
dotLabel linesOfText = "\"" ++ concatMap escape (intercalate "\n" linesOfText) ++ "\""
  where
    escape '"'  = "\\\""
    escape '\\' = "\\\\"
    escape '\n' = "\\n"
    escape '\r' = ""
    escape c    = [c]

-- Выводим масштаб и тяжесть отдельно, чтобы они оставались
-- заметны рядом с длинным описанием последствия.
consequenceLines :: Consequence -> [String]
consequenceLines consequence =
    wrapText 46 (consequenceName consequence) ++ wrapText 46 (consequenceType consequence)

consequenceType :: Consequence -> String
consequenceType consequence =
    "[" ++ scopeLabel (consequenceScope consequence)
        ++ ", " ++ severityLabel (consequenceSeverity consequence) ++ "]"

wrapText :: Int -> String -> [String]
wrapText limit = go "" . words
  where
    go current []
        | null current = []
        | otherwise = [current]
    go current (word : rest)
        | null current = go word rest
        | length current + 1 + length word <= limit = go (current ++ " " ++ word) rest
        | otherwise = current : go word rest

-- И текстовое дерево, и SVG используют один порядок признаков состояния.
stateFields :: SystemState -> [(String, Bool)]
stateFields state =
    [ ("миссия", missionAvailable state)
    , ("управление", controlAvailable state)
    , ("телеметрия", telemetryAvailable state)
    , ("навигация", navigationAvailable state)
    , ("атака отражена", attackRepelled state)
    ]

shortState :: SystemState -> String
shortState state = unwords
    [label ++ if value then ":+" else ":-" | (label, value) <- stateFields state]

scopeLabel :: ConsequenceScope -> String
scopeLabel Local    = "Локальное"
scopeLabel Systemic = "Системное"

severityLabel :: Severity -> String
severityLabel Catastrophic = "Катастрофическое"
severityLabel Hazardous    = "Аварийное"
severityLabel Major        = "Сложное"
severityLabel Minor        = "Усложнение условий полёта"

-- Округление применяется только при выводе. При обходе дерева
-- вероятности перемножаются с исходной точностью.
formatNumber :: Int -> Double -> String
formatNumber digits value =
    let rendered = showFFloat (Just digits) value ""
    in if '.' `elem` rendered
        then reverse (dropWhile (== '.') (dropWhile (== '0') (reverse rendered)))
        else rendered
